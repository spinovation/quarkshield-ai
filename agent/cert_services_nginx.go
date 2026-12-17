package main

import (
	"path/filepath"
	"strings"
)

var nginxConfigs = []string{
	"/etc/nginx/nginx.conf",
	"/usr/local/nginx/conf/nginx.conf",
	"/usr/local/etc/nginx/nginx.conf",
	"/opt/homebrew/etc/nginx/nginx.conf",
}

type nginxDirective struct {
	name  string
	args  []string
	block []nginxDirective
	file  string
}

type nginxParser struct {
	base  string // includes and certificate paths are relative to the main file's folder
	files int
}

func nginxServices(configs []string) []CertService {
	var out []CertService
	for _, conf := range configs {
		p := &nginxParser{base: filepath.Dir(conf)}
		var sites []siteBlock
		for _, d := range p.parseFile(conf, 0) {
			if d.name == "http" || d.name == "stream" || d.name == "mail" {
				sites = append(sites, p.sites(d)...)
			}
		}
		out = append(out, sitesToServices(sites)...)
	}
	return out
}

func (p *nginxParser) parseFile(path string, depth int) []nginxDirective {
	if depth > maxIncludeDepth || p.files >= maxConfigFiles {
		return nil
	}
	data, ok := readScanFile(path)
	if !ok {
		return nil
	}
	p.files++
	tokens := nginxTokens(string(data))
	pos := 0
	return p.parseBlock(tokens, &pos, path, depth)
}

func (p *nginxParser) parseBlock(tokens []nginxToken, pos *int, file string, depth int) []nginxDirective {
	var out []nginxDirective
	var words []string
	for *pos < len(tokens) {
		t := tokens[*pos]
		*pos++
		if t.quoted {
			words = append(words, t.text)
			continue
		}
		switch t.text {
		case ";":
			if len(words) == 0 {
				continue
			}
			if words[0] == "include" && len(words) > 1 {
				for _, f := range expandInclude(words[1], p.base) {
					out = append(out, p.parseFile(f, depth+1)...)
				}
			} else {
				out = append(out, nginxDirective{name: words[0], args: words[1:], file: file})
			}
			words = nil
		case "{":
			body := p.parseBlock(tokens, pos, file, depth)
			if len(words) > 0 {
				out = append(out, nginxDirective{name: words[0], args: words[1:], block: body, file: file})
			}
			words = nil
		case "}":
			return out
		default:
			words = append(words, t.text)
		}
	}
	return out
}

func (p *nginxParser) sites(ctx nginxDirective) []siteBlock {
	// "ssl" belongs to the socket: one server block that sets it turns it on for every
	// block listening on the same address.
	sslSockets := map[string]bool{}
	for _, s := range ctx.block {
		if s.name != "server" || s.block == nil {
			continue
		}
		legacy := false
		for _, d := range s.block {
			if d.name == "ssl" && len(d.args) > 0 && d.args[0] == "on" {
				legacy = true
			}
		}
		for _, d := range s.block {
			if d.name != "listen" || len(d.args) == 0 {
				continue
			}
			if legacy || hasWord(d.args[1:], "ssl") {
				if l := normalizeListener(d.args[0], "80"); l != "" {
					sslSockets[l] = true
				}
			}
		}
	}

	inherited := p.certPairs(ctx.block)
	var out []siteBlock
	for _, s := range ctx.block {
		if s.name != "server" || s.block == nil {
			continue
		}
		site := siteBlock{server: "nginx", configPath: s.file, isDefault: map[string]bool{}}
		for _, d := range s.block {
			switch d.name {
			case "server_name":
				site.names = append(site.names, d.args...)
			case "listen":
				if len(d.args) == 0 {
					continue
				}
				l := normalizeListener(d.args[0], "80")
				if l == "" || !sslSockets[l] {
					continue
				}
				if !hasWord(site.listeners, l) {
					site.listeners = append(site.listeners, l)
				}
				if hasWord(d.args[1:], "default_server") || hasWord(d.args[1:], "default") {
					site.isDefault[l] = true
				}
			}
		}
		// Inherit only when the block sets none of its own. One with a variable path has its
		// own certificate, which simply cannot be read from the file.
		if site.certs = p.certPairs(s.block); !hasDirective(s.block, "ssl_certificate") {
			site.certs = inherited
		}
		if len(site.listeners) > 0 {
			// Kept even without a certificate: it can still be the default site.
			out = append(out, site)
		}
	}
	return out
}

// certPairs reads ssl_certificate and ssl_certificate_key in order. Paths built from
// variables and inline "data:" or "engine:" values are not files, so they are skipped.
func (p *nginxParser) certPairs(block []nginxDirective) [][2]string {
	var certs, keys []string
	for _, d := range block {
		if len(d.args) == 0 {
			continue
		}
		switch d.name {
		case "ssl_certificate":
			certs = append(certs, d.args[0])
		case "ssl_certificate_key":
			keys = append(keys, d.args[0])
		}
	}
	var out [][2]string
	for i, c := range certs {
		c = p.filePath(c)
		if c == "" {
			continue
		}
		key := ""
		if i < len(keys) {
			key = p.filePath(keys[i])
		}
		out = append(out, [2]string{c, key})
	}
	return out
}

func (p *nginxParser) filePath(v string) string {
	if v == "" || strings.Contains(v, "$") || strings.HasPrefix(v, "data:") || strings.HasPrefix(v, "engine:") || strings.HasPrefix(v, "store:") {
		return ""
	}
	if filepath.IsAbs(v) {
		return filepath.Clean(v)
	}
	return filepath.Join(p.base, v)
}

func hasDirective(block []nginxDirective, name string) bool {
	for _, d := range block {
		if d.name == name {
			return true
		}
	}
	return false
}

func hasWord(words []string, w string) bool {
	for _, x := range words {
		if x == w {
			return true
		}
	}
	return false
}

type nginxToken struct {
	text   string
	quoted bool
}

// nginxTokens splits a configuration file. Lua blocks hold another language whose quotes
// and comments would confuse the parser, so their contents are dropped.
func nginxTokens(src string) []nginxToken {
	var out []nginxToken
	var word strings.Builder
	flush := func() {
		if word.Len() > 0 {
			out = append(out, nginxToken{text: word.String()})
			word.Reset()
		}
	}
	for i := 0; i < len(src); i++ {
		c := src[i]
		switch {
		case c == '\\' && i+1 < len(src):
			i++
			word.WriteByte(src[i])
		case c == '#' && word.Len() == 0:
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case (c == '"' || c == '\'') && word.Len() == 0:
			var q strings.Builder
			for i++; i < len(src) && src[i] != c; i++ {
				if src[i] == '\\' && i+1 < len(src) {
					i++
				}
				q.WriteByte(src[i])
			}
			out = append(out, nginxToken{text: q.String(), quoted: true})
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			flush()
		case c == '$' && i+1 < len(src) && src[i+1] == '{':
			for i < len(src) && src[i] != '}' {
				word.WriteByte(src[i])
				i++
			}
			word.WriteByte('}')
		case c == '{' || c == '}' || c == ';':
			flush()
			out = append(out, nginxToken{text: string(c)})
			if c == '{' && len(out) > 1 && strings.HasSuffix(out[len(out)-2].text, "_by_lua_block") {
				for level := 1; i+1 < len(src) && level > 0; {
					i++
					if src[i] == '{' {
						level++
					} else if src[i] == '}' {
						level--
					}
				}
				out = append(out, nginxToken{text: "}"})
			}
		default:
			word.WriteByte(c)
		}
	}
	flush()
	return out
}
