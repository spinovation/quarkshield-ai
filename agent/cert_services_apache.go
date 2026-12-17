package main

import (
	"net"
	"path/filepath"
	"regexp"
	"strings"
)

var apacheConfigs = []string{
	"/etc/apache2/apache2.conf",
	"/etc/httpd/conf/httpd.conf",
	"/usr/local/apache2/conf/httpd.conf",
	"/usr/local/etc/httpd/httpd.conf",
	"/opt/homebrew/etc/httpd/httpd.conf",
}

type apacheSite struct {
	file      string
	addresses []string
	names     []string
	engineOn  *bool
	certs     []string
	keys      []string
}

type apacheParser struct {
	root    string
	defines map[string]string
	files   int
	global  apacheSite
	sites   []*apacheSite
	current *apacheSite
}

func apacheServices(configs []string) []CertService {
	var out []CertService
	for _, conf := range configs {
		// Without a ServerRoot line, Debian uses the folder of the main file and the
		// others use its parent ("conf/httpd.conf").
		root := filepath.Dir(conf)
		if filepath.Base(root) == "conf" {
			root = filepath.Dir(root)
		}
		p := &apacheParser{root: root, defines: map[string]string{}}
		p.parseFile(conf, 0)
		out = append(out, sitesToServices(p.siteBlocks())...)
	}
	return out
}

func (p *apacheParser) parseFile(path string, depth int) {
	if depth > maxIncludeDepth || p.files >= maxConfigFiles {
		return
	}
	data, ok := readScanFile(path)
	if !ok {
		return
	}
	p.files++
	text := strings.ReplaceAll(strings.ReplaceAll(string(data), "\r\n", "\n"), "\\\n", " ")
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		p.directive(apacheWords(p.substitute(line)), path, depth)
	}
}

// directive handles one line. <IfModule> and <IfDefine> contents are read as if active:
// whether they are is only known to the running server, and the live check settles it.
func (p *apacheParser) directive(words []string, file string, depth int) {
	if len(words) == 0 {
		return
	}
	name, args := strings.ToLower(words[0]), words[1:]
	if name == "</virtualhost>" {
		p.current = nil
		return
	}
	if name == "<virtualhost" {
		p.current = &apacheSite{file: file, addresses: args}
		p.sites = append(p.sites, p.current)
		return
	}
	if len(args) == 0 {
		return
	}
	site := p.current
	if site == nil {
		site = &p.global
	}
	switch name {
	case "serverroot":
		p.root = args[0]
	case "define":
		if len(args) > 1 {
			p.defines[args[0]] = args[1]
		}
	case "include", "includeoptional":
		for _, f := range expandInclude(args[0], p.root) {
			p.parseFile(f, depth+1)
		}
	case "servername":
		site.names = append([]string{apacheHostName(args[0])}, site.names...)
	case "serveralias":
		site.names = append(site.names, args...)
	case "sslengine":
		on := strings.EqualFold(args[0], "on") || strings.EqualFold(args[0], "optional")
		site.engineOn = &on
	case "sslcertificatefile":
		site.certs = append(site.certs, p.filePath(args[0]))
	case "sslcertificatekeyfile":
		site.keys = append(site.keys, p.filePath(args[0]))
	}
}

func (p *apacheParser) siteBlocks() []siteBlock {
	var out []siteBlock
	for _, s := range p.sites {
		on := s.engineOn
		if on == nil {
			on = p.global.engineOn
		}
		if on == nil || !*on {
			continue
		}
		certs, keys := s.certs, s.keys
		if len(certs) == 0 {
			certs, keys = p.global.certs, p.global.keys
		}
		b := siteBlock{server: "apache", configPath: s.file, names: s.names}
		for _, a := range s.addresses {
			if l := normalizeListener(a, "443"); l != "" && !hasWord(b.listeners, l) {
				b.listeners = append(b.listeners, l)
			}
		}
		for i, c := range certs {
			if c == "" {
				continue
			}
			key := c // Apache reads the key from the certificate file when none is set
			if i < len(keys) {
				key = keys[i]
			}
			b.certs = append(b.certs, [2]string{c, key})
		}
		if len(b.listeners) > 0 {
			out = append(out, b)
		}
	}
	return out
}

func (p *apacheParser) filePath(v string) string {
	if v == "" || strings.Contains(v, "${") || strings.HasPrefix(v, "pkcs11:") {
		return ""
	}
	if filepath.IsAbs(v) {
		return filepath.Clean(v)
	}
	return filepath.Join(p.root, v)
}

var apacheVariable = regexp.MustCompile(`\$\{([^}]+)\}`)

func (p *apacheParser) substitute(line string) string {
	return apacheVariable.ReplaceAllStringFunc(line, func(m string) string {
		if v, ok := p.defines[m[2:len(m)-1]]; ok {
			return v
		}
		return m
	})
}

// apacheHostName drops the optional scheme and port from a ServerName value.
func apacheHostName(v string) string {
	if i := strings.Index(v, "://"); i >= 0 {
		v = v[i+3:]
	}
	if h, _, err := net.SplitHostPort(v); err == nil {
		return h
	}
	return v
}

// apacheWords splits a line on spaces, honouring quotes. The ">" that closes a section
// header is removed.
func apacheWords(line string) []string {
	if strings.HasPrefix(line, "<") && !strings.HasPrefix(line, "</") {
		line = strings.TrimSuffix(line, ">")
	}
	var out []string
	var word strings.Builder
	var quote byte
	inWord := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				word.WriteByte(c)
			}
		case c == '"' || c == '\'':
			quote, inWord = c, true
		case c == ' ' || c == '\t':
			if inWord {
				out = append(out, word.String())
				word.Reset()
				inWord = false
			}
		default:
			word.WriteByte(c)
			inWord = true
		}
	}
	if inWord {
		out = append(out, word.String())
	}
	return out
}
