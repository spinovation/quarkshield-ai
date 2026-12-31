# Certificate automation (CLM): license, enable and test

This guide is for two people:

- the **platform administrator** who licenses certificate automation for a customer, and
- the **tester** (or the customer's administrator) who sets it up and checks that it works.

It covers what exists today. **Today the product renews a certificate on Nginx or Apache on Linux when an administrator starts the job.** It sets up who may approve, which devices take part and what each renewal is allowed to do. The helper creates the certificate key and signing request, the runner orders the certificate, and the helper installs it, reloads the web server, checks what the server presents and puts the old certificate back if that check fails. Nothing starts a renewal by itself before a certificate expires yet. Section 7 lists what cannot be tested yet.

The certificate inventory and the expiry alerts are part of the base product and need no CLM license.

---

## 1. The CLM license

Certificate automation has its own license. It is separate from the endpoint license keys and from the plan add-ons (Threat Model, QSG). One license per customer says:

| Field | Meaning |
|---|---|
| Plan | `pilot` or `production` |
| Bindings | How many certificates the customer may put under automation |
| Devices | How many helpers and runners the customer may enroll |
| Ends on | The last day of the license (end of day, UTC) |
| Note | Free text, for example an order number |

Defaults when a value is left out:

| Plan | Bindings | Devices | Length |
|---|---|---|---|
| Pilot | 5 | 6 | 90 days |
| Production | 50 | 20 | 365 days |

The plan sets the defaults only. It does not change what the software does. In particular, a second approver for production is not enforced by the software yet.

### License states

| State | How it is reached | What the customer can do |
|---|---|---|
| Not licensed | No license was ever granted | Nothing. Every CLM screen and route is refused. |
| Active | Granted, resumed or renewed, and the end date is in the future | Everything |
| Ended | The end date has passed | Read and stop only |
| Suspended | A platform administrator suspended it | Read and stop only |
| Withdrawn | A platform administrator withdrew it | Read and stop only |

"Read and stop only" means the customer can still:

- see its approver keys, devices, bindings and jobs, and export its audit log;
- pause a binding, cancel a job, withdraw a revocation order that is still waiting, revoke a device, revoke an approver key.

It cannot register an approver key, create an enrollment code, enroll a device, create a binding, upload a grant, upload a revocation order, upload an emergency order or start a renewal.

**A renewal that has already started is allowed to finish** after the license ends or is stopped, so that no web server is left half way through a certificate switch. Once no renewal is running, devices are refused.

### Who can change a license

Only a platform administrator (`superadmin` or `root_admin`). Support, security and audit roles cannot. A customer cannot change its own license.

A license gives platform staff no part in the customer's work. Platform staff still cannot register approver keys, upload grants, enroll devices or start renewals for a customer.

Every license change is written into the customer's own CLM audit log, with the administrator's email address and, for suspend, resume and withdraw, the reason typed. The customer sees these entries in its audit export.

### Going over a limit

Making a license smaller than what is in use is allowed. Nothing is removed. Nothing new can be added until use is back under the limit. An enrollment code that has not been used yet counts as a device until it is used or expires (codes expire on their own).

Bindings cannot be deleted yet, so a binding counts against the license for good.

---

## 2. License a customer (platform administrator)

### In the console

1. Sign in as a platform administrator and open **Admin & License Panel**, then **License Management**.
2. Find the customer's row in **Active & Registered Licenses**. The **Cert Automation** column, next to **QSG**, shows **Disabled**.
3. Select **Disabled**. It changes to **Enabled**. The customer now has a pilot license with the usual values (5 bindings, 6 devices, 90 days).
4. To see or change the plan, the limits, the end date or the note, select **Cert Automation details** under **Actions** in the same row. The button also shows the plan, the bindings in use and the end date.

To switch certificate automation off, select **Enabled**. It changes to **Disabled**. This suspends the license; nothing is deleted. Select it again to switch it back on with the same plan, limits and end date.

The switch records "Disabled in the License Panel" or "Enabled in the License Panel" as the reason in the customer's audit log. To record your own reason, or to withdraw a license for good, use **Cert Automation details**.

When a license has ended or was withdrawn, the column shows **Disabled** with **License ended** or **License withdrawn** under it. Selecting it opens the details, because a new end date is needed.

A row with no client record shows **No client record**. Create the client first.

### With the API

Replace `$ADMIN` with a platform administrator's session token and `acme` with the client name.

```bash
# Grant or change. Values left out keep their current value, or the plan default.
curl -sS -X PUT https://quarkshield.ai/api/admin/clients/acme/clm-license \
  -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/json" \
  -d '{"plan":"pilot","maxBindings":5,"maxDevices":6,"expiresAt":"2027-06-30","note":"Pilot, order 4411"}'

# Suspend, resume or withdraw. A reason is required.
curl -sS -X POST https://quarkshield.ai/api/admin/clients/acme/clm-license/suspend \
  -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/json" \
  -d '{"reason":"Invoice 77 unpaid"}'

# Every customer's license and how much is in use.
curl -sS https://quarkshield.ai/api/admin/clm/licenses -H "Authorization: Bearer $ADMIN"
```

The old add-on switch refuses `clm` and points here.

### What the customer sees

```bash
curl -sS https://quarkshield.ai/api/clm/license -H "Authorization: Bearer $TOKEN"
```

This answers for every signed-in user of the customer, also when there is no license. It returns the state, plan, limits, end date and current use.

In the console a customer with a license on record sees a **Certificates** tab in the left menu. A customer who has never had a license does not see the tab at all. A customer whose license has ended, or was suspended or withdrawn, still sees it and can read everything, but cannot add or start anything.

The tab has three pages:

| Page | What it shows |
|---|---|
| **Overview** | Counts (certificates under automation, ending within 7, 30 and 90 days, renewals due or running, devices), a **Needs attention** list, the next 90 days of renewals against maintenance windows, renewals in progress by step, the key types of the certificates the scanner found in use, and the devices with their last contact. Until an approver key, a helper, a runner, a certificate and a grant all exist, it opens with a **Getting started** list. |
| **Automation** | The license, its limits and its use, and six sections: Managed certificates (certificates and listeners with a key exchange grant), Renewals, Emergency rotation, Revocations, Devices and Approver keys. |
| **Activity** | The latest 100 events, newest first. The complete log with its hashes is still the audit export on the Automation page. |

**Needs attention** lists a renewal that failed, was rolled back, is waiting to retry or needs someone; a certificate that has expired or ends within 7 days; a certificate with no grant, or a grant that has run out or runs out within 30 days; automatic renewal on hold; a maintenance window that opens after the certificate ends; a device with no contact for a day; no runner enrolled; and certificates the scanner found that end within 30 days and are not under automation.

The list of every certificate the scanner found is part of the base product. It is under **Cryptographic BOM (CBOM)**, on the **Certificate Inventory** tab, for every customer.

---

## 3. What you need to test the whole flow

| Item | Detail |
|---|---|
| A customer (tenant) | With a tenant administrator login. The tenant name, in lowercase, is used in every command below. |
| A CLM license | Granted as in section 2. A pilot license is enough. |
| Approver machine | Any laptop. Holds the approver key. |
| Helper host | A Linux host standing in for a web server. No web server is needed for today's tests. |
| Runner host | A second Linux host. For a quick test it can be the same machine with a different `--dir`. |
| The two tools | `quarkshield-approver` and `quarkshield-clm`. They are not in the release download yet. Build them from the repository with Go 1.27. |

Build the tools:

```bash
cd agent
go build -o quarkshield-approver ./cmd/quarkshield-approver
go build -o quarkshield-clm ./cmd/quarkshield-clm
```

For another platform, set `GOOS` and `GOARCH`, for example `GOOS=linux GOARCH=amd64`.

There are no console screens for the customer's CLM work yet. The steps below use `curl`. To get the tenant administrator's session token, sign in to the console in a browser, open the developer tools console and run `sessionStorage.getItem('quarkshield_token')`. Then:

```bash
export QS=https://quarkshield.ai
export TOKEN='<the session token>'
export TENANT=acme
```

Treat the token as a password. It stops working when the session ends.

---

## 4. Set up and run a renewal job

Each step says who does it and what a correct result looks like.

The tenant administrator's steps can be done in the console instead of with `curl`, on the **Automation** page of the **Certificates** tab:

| Step | In the console |
|---|---|
| 2. Register the approver key | Approver keys, **Register an approver key**: choose or paste the statement file. |
| 4. Create an enrollment code | Devices, **Create an enrollment code**. The code is shown once. |
| 7. Create a binding | Managed certificates, **Add a certificate**. The values for the approver are shown, and stay available under the certificate (**Copy details for the approver**). |
| 9. Upload the grant | Managed certificates, **Upload a signed grant**: choose or paste the signed file. |
| 11. Start a renewal | Open the certificate, **Renew now**, then confirm. |
| 12f. Watch automatic renewal | Each certificate shows Scheduled, Due now, Renewing, On hold or Off, with the reason, the renewal date and the maintenance windows. |
| 13. Export the audit log | **Export audit log**, top right. |

Pause, resume, cancel a renewal, revoke a device and revoke an approver key are there too. Revoke and cancel ask once more before they act. A user who is not a tenant administrator sees everything and can change nothing. The approver's and the devices' steps stay on the command line: the console never holds a signing key.

### Step 1. Approver: create the approver key

```bash
./quarkshield-approver keygen --key approver.key
```

It asks for a passphrase twice and prints a key ID. Back the file up offline. The private key never leaves this machine.

### Step 2. Approver and tenant administrator: register the approver key

```bash
./quarkshield-approver register --key approver.key --tenant $TENANT --label "Ops approver" --out approver.statement.json

curl -sS -X POST $QS/api/clm/approver-keys -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d "{\"statement\": $(cat approver.statement.json)}"
```

Expected: HTTP 201 and the key ID. The statement must be less than 7 days old.

Print the approver's public key. Each device needs it at enrollment:

```bash
./quarkshield-approver pubkey --key approver.key
```

### Step 3. Each device: create the device key

On the helper, and again on the runner:

```bash
sudo ./quarkshield-clm keygen --dir /etc/quarkshield-clm
```

It prints the **device public key** and the **key thumbprint**. Send both to the approver.

### Step 4. Tenant administrator: create an enrollment code for each device

```bash
curl -sS -X POST $QS/api/clm/enroll-codes -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"role":"helper","host":"web04"}'
```

Use `"role":"runner"` and the runner's host name for the runner. Expected: HTTP 201 and a code that starts with `qsclm_`. The code is shown once and can be used once.

### Step 5. Approver: sign each enrollment

```bash
./quarkshield-approver sign-enrollment --key approver.key --tenant $TENANT \
  --role helper --host web04 --device-key '<device public key>' --out web04.enrollment.json
```

The role and host must be the same as in step 4.

### Step 6. Each device: enroll

```bash
sudo ./quarkshield-clm enroll --dir /etc/quarkshield-clm --server $QS \
  --code '<code from step 4>' --enrollment web04.enrollment.json --approver-key '<approver public key>'
```

Expected: `Enrolled as dev_… (helper, web04) for acme.` and the pinned approver key ID. Check with:

```bash
sudo ./quarkshield-clm status --dir /etc/quarkshield-clm
curl -sS $QS/api/clm/devices -H "Authorization: Bearer $TOKEN"
```

### Step 7. Tenant administrator: create a binding

A binding is one certificate on one web server. Use the helper's device ID from the device list.

```bash
curl -sS -X POST $QS/api/clm/bindings -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"deviceId":"dev_…","label":"portal on web04"}'
```

Expected: HTTP 201. The answer has a `forGrant` part with the tenant, the binding ID and the helper's key thumbprint. Send it to the approver.

### Step 8. Approver: write and sign the grant

```bash
./quarkshield-approver example-grant --out grant.json
```

Edit `grant.json`:

- `tenant`, `binding_id`, `device_key_sha256`: from `forGrant` in step 7.
- `runner_key_sha256`: the runner's key thumbprint from step 3.
- `names`: the host names the certificate may carry.
- `expires_at`: a date in the future.
- `version`: 1 for the first grant of a binding. Each later grant for the same binding must be one higher.
- `renewal.fallback_lifetime_fraction_remaining`: when a renewal starts by itself. `0.33` means: once a third of the certificate's lifetime is left (day 60 of a 90-day certificate). From 0.1 to 0.9.
- `renewal.max_orders_per_7_days`: the most renewals that may start for this binding in seven days, by hand and automatic together.
- `maintenance_windows`: when the helper may switch certificates on the host. Leave the list empty to allow any time. See step 12f.

```bash
./quarkshield-approver sign-grant --key approver.key --in grant.json --out grant.signed.json
```

The tool prints what is being authorized and asks before it signs.

### Step 9. Tenant administrator: upload the grant

```bash
curl -sS -X POST $QS/api/clm/grants -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d "{\"grant\": $(cat grant.signed.json)}"
```

Expected: HTTP 201.

### Step 10. Each device: fetch its grants

```bash
sudo ./quarkshield-clm sync-grants --dir /etc/quarkshield-clm
```

Expected: `accepted bnd_… version 1 (portal.example.com), expires …`. The device checks the grant against the approver key it pinned, not against anything the server says.

### Step 11. Tenant administrator: start a renewal

```bash
curl -sS -X POST $QS/api/clm/jobs -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"bindingId":"bnd_…"}'
```

Expected: HTTP 201 and a job in state `SCHEDULED`.

### Step 12. Runner: write its settings

The runner reads `runner.json` in its directory. The customer writes it. Nothing in it comes from QuarkShield, and the DNS credential never leaves the runner.

```json
{
  "connectors": {
    "letsencrypt-staging": {
      "directory_url": "https://acme-staging-v02.api.letsencrypt.org/directory",
      "terms_agreed": true,
      "contact_email": "ops@example.com",
      "dns": {
        "provider": "cloudflare",
        "zone_id": "<32-character zone ID>",
        "token_file": "/etc/quarkshield-clm/cloudflare.token"
      }
    }
  }
}
```

- The connector name and `directory_url` must be the same as `ca.connector` and `ca.directory_url` in the grant. If they differ the runner refuses the job.
- `terms_agreed` must be `true`. It records that the customer accepted the certificate authority's terms.
- The token file holds a Cloudflare API token that can edit DNS in that one zone. Set its mode to `0600`; the runner refuses a file other users can read.
- The DNS provider is Cloudflare (above), Amazon Route 53 (Step 12-R53), Azure DNS (Step 12-AZ), Google Cloud DNS (Step 12-GCP) or your own name server (Step 12-DDNS). A field that belongs to another provider is refused.
- A private certificate authority that does not speak ACME (Vault, AWS Private CA, Microsoft AD CS) uses a different kind of connector with no `dns` part: see Step 12-PCA.
- To prove a name over HTTP in place of DNS, see Step 12-HTTP. A commercial certificate authority that gives you a key ID and key for your account needs Step 12-EAB.
- DNS hosted somewhere else: create a CNAME from `_acme-challenge.<name>` to a name in a zone at one of these providers. The runner follows it and proves control there, so the main DNS credential never goes on the runner.
- Optional: `ca_bundle_file` (roots for a private certificate authority), `dns_check` (`resolve`, the default, waits until the runner can see the record; `wait` sleeps for `dns_wait_seconds`), `no_follow_cname`.

Use the certificate authority's staging address for tests, so no real certificate is issued and no production limit is used up.

### Step 12-R53. Runner: use Amazon Route 53 for DNS

For a name whose DNS is in Route 53, replace the `dns` part of the connector with one of these.

With an access key in a file:

```json
"dns": {
  "provider": "route53",
  "zone_id": "<hosted zone ID, starts with Z>",
  "credentials_file": "/etc/quarkshield-clm/route53.json"
}
```

The credentials file is JSON. Set its mode to `0600`; the runner refuses a file other users can read.

```json
{ "access_key_id": "AKIA…", "secret_access_key": "…" }
```

With the role attached to the EC2 instance the runner is on (no key to store):

```json
"dns": {
  "provider": "route53",
  "zone_id": "<hosted zone ID, starts with Z>",
  "instance_role": true
}
```

- Set exactly one of `credentials_file` and `instance_role`.
- The instance role is read from the instance metadata service, version 2. The hop limit must let the runner reach it (the default of 1 works when the runner is not in a container).
- For AWS GovCloud (US) add `"region": "us-gov-west-1"`. The default is `us-east-1`, which is the commercial partition.
- For a public certificate authority the hosted zone must be the public zone. See "Public and private zones" below.

The key or role needs only this policy. Replace `<ZONE_ID>`; in GovCloud the ARNs start with `arn:aws-us-gov`.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["route53:ListResourceRecordSets", "route53:ChangeResourceRecordSets"],
      "Resource": "arn:aws:route53:::hostedzone/<ZONE_ID>"
    },
    { "Effect": "Allow", "Action": "route53:GetChange", "Resource": "arn:aws:route53:::change/*" }
  ]
}
```

To limit the key to TXT records, add this condition to the first statement:

```json
"Condition": { "ForAllValues:StringEquals": { "route53:ChangeResourceRecordSetsRecordTypes": ["TXT"] } }
```

What the runner does in Route 53:

| Moment | Action |
|---|---|
| Before validation | Reads the TXT record set at `_acme-challenge.<name>`, adds its value and writes the set back. Values already there are kept, and so is the set's TTL. A new set gets a TTL of 60 seconds. |
| After the change | Waits up to two minutes for Route 53 to report the change as applied on all its servers, then checks the record as usual (`dns_check`). |
| After validation, pass or fail | Removes only its own value. If it was the last value, the record set is deleted. |

If the request is refused the job result names the AWS error, for example `AccessDenied` (the policy is missing an action or names another zone), `SignatureDoesNotMatch` (wrong secret key, or a GovCloud key without `region`) or `NoSuchHostedZone`.

### Step 12-AZ. Runner: use Azure DNS

With an app registration's secret in a file:

```json
"dns": {
  "provider": "azure",
  "zone": "example.com",
  "subscription_id": "<subscription ID>",
  "resource_group": "<resource group that holds the zone>",
  "credentials_file": "/etc/quarkshield-clm/azure.json"
}
```

The credentials file is JSON, mode `0600`:

```json
{ "tenant_id": "<tenant ID>", "client_id": "<application (client) ID>", "client_secret": "…" }
```

With the managed identity of the Azure VM the runner is on (no secret to store), replace `credentials_file` with:

```json
"managed_identity": true
```

- Set exactly one of `credentials_file` and `managed_identity`. For a user-assigned identity add `"identity_client_id": "<its client ID>"`.
- For Azure Government add `"cloud": "usgovernment"`. The default is the public cloud.
- For an Azure Private DNS zone add `"private_zone": true`.
- `zone` is the zone's name in lower case. The name being proved must be inside it.
- Give the app registration or identity the role **DNS Zone Contributor** on the zone only (**Private DNS Zone Contributor** for a private zone), not on the subscription.

The runner reads the TXT record set, adds its value and writes it back only if nobody changed the set in between. Other values, the TTL and the set's metadata are kept. Afterwards it removes only its own value.

Errors name the Azure code, for example `AuthorizationFailed` (the role is missing), `ResourceNotFound` (wrong subscription, resource group or zone, or `private_zone` set the wrong way) or `invalid_client` (wrong secret).

### Step 12-GCP. Runner: use Google Cloud DNS

With a service account key file, as downloaded from Google Cloud, mode `0600`:

```json
"dns": {
  "provider": "google",
  "project": "<project ID>",
  "zone": "<managed zone name>",
  "credentials_file": "/etc/quarkshield-clm/google-sa.json"
}
```

With the service account of the Compute Engine VM the runner is on (no key to store), replace `credentials_file` with:

```json
"instance_service_account": true
```

- Set exactly one of `credentials_file` and `instance_service_account`.
- `zone` is the managed zone's name (for example `example-zone`), not its DNS name.
- The service account needs these permissions on the project: `dns.resourceRecordSets.list`, `.create`, `.update`, `.delete`, `dns.changes.create` and `dns.changes.get`. The predefined role **DNS Administrator** has them; a custom role with only these is narrower.
- With the VM's service account, the VM's access scopes must also allow Cloud DNS read and write.
- The same settings work for a private managed zone.

The runner sends "remove the set as it is now, add it with my value" as one change, so a change made by someone else at the same moment makes it fail cleanly and try again. It waits up to two minutes for Cloud DNS to report the change done.

### Step 12-DDNS. Runner: use your own name server (RFC 2136)

For a zone on a name server you run (BIND, Knot, PowerDNS, Infoblox and others that take signed dynamic updates), replace the `dns` part of the connector with this.

```json
"dns": {
  "provider": "rfc2136",
  "zone": "example.com",
  "server": "ns1.example.com:53",
  "tsig_key_name": "clm-runner.keys.example.com",
  "tsig_algorithm": "hmac-sha256",
  "tsig_secret_file": "/etc/quarkshield-clm/tsig.secret"
}
```

- `server` is the zone's primary name server, with its port. The update goes over TCP.
- `tsig_secret_file` holds the key's base64 secret, at least 16 bytes, in a file with mode `0600`.
- `tsig_algorithm` is `hmac-sha256` (the default), `hmac-sha384` or `hmac-sha512`. MD5 and SHA-1 keys are refused.
- Give the key the least it needs. In BIND, for one host:

```
update-policy { grant clm-runner.keys.example.com name _acme-challenge.portal.example.com TXT; };
```

What the runner does on the name server:

| When | What happens |
|---|---|
| Publish | Sends one update that adds its TXT value. Other values at the name stay. |
| After the certificate is issued or the order fails | Sends one update that removes that value only. |
| Every answer | Must be signed with the same key. An unsigned or wrongly signed answer is treated as a failure. |

If other values are already at the name, some servers change their TTL to 60 seconds when the runner adds its value.

Not built: updates signed with Kerberos (GSS-TSIG). Active Directory DNS zones set to "secure only" accept nothing else, so they cannot be used directly; delegate `_acme-challenge.<name>` with a CNAME to a zone that takes TSIG updates.

### Step 12-PCA. Runner: use a private certificate authority (Vault, AWS Private CA, AD CS)

These authorities issue without ACME and ask for no DNS proof. What decides whether a certificate is issued is the authority's own policy and the runner's credential for it. The grant still decides which authority is asked and for which names, and the runner still refuses a certificate that carries any other name or another key.

The connector has a `type`, no `dns` part, and no `terms_agreed`. `directory_url` is the authority's address, and the grant must carry the same address in `ca.directory_url`. `ca_bundle_file` names the roots for the authority's own HTTPS address, when it is not publicly trusted.

**HashiCorp Vault (PKI secrets engine).** The address is the signing address of one role.

```json
"vault-web": {
  "type": "vault",
  "directory_url": "https://vault.example.com:8200/v1/pki_int/sign/web-servers",
  "ca_bundle_file": "/etc/quarkshield-clm/vault-ca.pem",
  "vault": { "role_id": "<AppRole role ID>", "secret_id_file": "/etc/quarkshield-clm/vault.secret-id", "ttl": "720h" }
}
```

- Sign in with an AppRole (`role_id` and `secret_id_file`, and `auth_mount` if the method is not mounted at `approle`), or with a token (`token_file`). A token ends; the runner does not renew it.
- Optional: `namespace` (Vault Enterprise and HCP), `ttl` (otherwise the role's default).
- The Vault policy needs only `update` on that one path: `path "pki_int/sign/web-servers" { capabilities = ["update"] }`. The role must allow the names in the grant.

**AWS Private CA.** The address is the authority's ARN written as an address: `https://acm-pca.<region>.amazonaws.com/<account>/certificate-authority/<CA id>`.

```json
"aws-pca": {
  "type": "aws-private-ca",
  "directory_url": "https://acm-pca.us-east-1.amazonaws.com/123456789012/certificate-authority/11111111-2222-4333-8444-555555555555",
  "aws_private_ca": {
    "ca_arn": "arn:aws:acm-pca:us-east-1:123456789012:certificate-authority/11111111-2222-4333-8444-555555555555",
    "credentials_file": "/etc/quarkshield-clm/aws-pca.json",
    "signing_algorithm": "SHA256WITHRSA",
    "validity_days": 90
  }
}
```

- `credentials_file` is the same shape as for Route 53; or set `instance_role` to `true` on an EC2 instance.
- `signing_algorithm` must fit the authority's own key: `SHA256WITHRSA`, `SHA384WITHRSA`, `SHA512WITHRSA`, `SHA256WITHECDSA`, `SHA384WITHECDSA` or `SHA512WITHECDSA`.
- `validity_days` is from 1 to 825. Optional: `template_arn` (the default is the server certificate template, `EndEntityServerAuthCertificate/V1`), `api_base` (a VPC endpoint).
- The IAM policy needs `acm-pca:IssueCertificate` and `acm-pca:GetCertificate` on that one authority. AWS GovCloud ARNs (`arn:aws-us-gov:`) are accepted.
- A step repeated within about five minutes gets the same certificate again, not a second one.

**Microsoft AD CS (web enrollment).** The address is the web enrollment address.

```json
"corp-ca": {
  "type": "adcs",
  "directory_url": "https://ca01.corp.example.com/certsrv",
  "ca_bundle_file": "/etc/quarkshield-clm/corp-root.pem",
  "adcs": { "template": "WebServer", "credentials_file": "/etc/quarkshield-clm/adcs.json" }
}
```

- The credentials file holds `{"username": "CORP\\svc-clm", "password": "..."}`, mode `0600`. The account needs Enroll on the template.
- The Certification Authority Web Enrollment role must be installed, over HTTPS, with **Basic authentication** turned on for the `certsrv` site. The runner does not sign in with Kerberos or NTLM.
- `template` is the template's name (`WebServer`), not its display name. The template must take the names from the request and must issue without a CA manager's approval. A request that is held for approval fails the job, because the runner cannot collect it later.

For all three, the runner sends the certificate and the issuing authorities to the helper and leaves the root out.

### Step 12-HTTP. Runner: prove a name over HTTP (HTTP-01)

Use this when you cannot give the runner a DNS credential. The certificate authority fetches `http://<name>/.well-known/acme-challenge/<token>` on port 80 and expects a fixed answer. Set `challenge` to `http-01` and replace the `dns` part with an `http` part:

```json
{
  "connectors": {
    "letsencrypt-staging": {
      "directory_url": "https://acme-staging-v02.api.letsencrypt.org/directory",
      "terms_agreed": true,
      "challenge": "http-01",
      "http": { "mode": "webroot", "webroot": "/var/www/html" }
    }
  }
}
```

Pick the mode by where the runner is:

| Mode | The `http` part | Use it when |
|---|---|---|
| `webroot` | `{"mode": "webroot", "webroot": "/var/www/html"}` | The runner can write into the directory the web server serves for the name (it runs on the web server, or the directory is shared). It writes one small file under `.well-known/acme-challenge/` and removes it afterwards. |
| `listen` | `{"mode": "listen", "listen": ":80"}` | The name points at the runner, or the web server or load balancer passes `/.well-known/acme-challenge/` on to the runner. The runner listens only during the proof and answers only that one address. `listen` defaults to `:80`. |
| `stateless` | `{"mode": "stateless"}` | The runner is on another machine and the web server can be changed once. The web server answers every token by itself, and the runner does nothing per order. |

For `stateless`, print the thumbprint of the runner's account key once:

```bash
quarkshield-clm acme-thumbprint -dir /etc/quarkshield-clm -connector letsencrypt-staging
```

Then make the web server answer `<token>.<thumbprint>`. On Nginx, in the port 80 server block:

```nginx
location ~ ^/\.well-known/acme-challenge/([-_a-zA-Z0-9]+)$ {
    default_type text/plain;
    return 200 "$1.<thumbprint>";
}
```

The thumbprint is not a secret. It changes only if the file `acme/<connector>.account.key` in the runner's directory is replaced.

- **No wildcards.** A name such as `*.apps.example.com` can be proven only through DNS. The runner refuses the job before it orders anything (`wildcard_needs_dns`).
- **Port 80 from the internet.** The certificate authority must reach port 80 of every name in the certificate. A redirect to HTTPS is followed by Let's Encrypt, but the answer must still be there.
- **Several servers behind one name.** With `webroot` and `listen`, every server that can receive the request must give the answer. `stateless` on each server avoids this.
- **`listen` on port 80** needs the runner to run as root or to hold the right to bind low ports, and the port must be free.
- **File access with `webroot`.** The runner makes the file and any directory it creates readable by everyone, so the web server's user can read them.
- With `http-01`, the settings `dns`, `dns_check`, `dns_wait_seconds` and `no_follow_cname` are refused.

### Step 12-EAB. Runner: tie the account to your account at the certificate authority (EAB)

Some certificate authorities (for example ZeroSSL, Google Trust Services, Sectigo and DigiCert's ACME service) issue only to an ACME account that is tied to a customer account. They give you a key ID and a key. Add an `eab` part to the connector:

```json
"eab": {
  "key_id": "<key ID from the certificate authority>",
  "hmac_key_file": "/etc/quarkshield-clm/eab.key"
}
```

- The key file holds the key exactly as the certificate authority shows it (base64), on one line, mode `0600`.
- The runner sends the key once, when it creates its account. On later orders it finds the account by its own account key and does not send the binding again, so a key that is good for one use is enough.
- Keep `acme/<connector>.account.key` in the runner's directory. If it is lost, the runner needs a new key ID and key from the certificate authority.
- `algorithm` is `HS256` unless the certificate authority says `HS384` or `HS512`.
- `eab` works with both `dns-01` and `http-01`.
- If the certificate authority demands a binding and the connector has no `eab` part, the job fails with `ca_external_account_required`.

### Public and private zones

| Case | Works? |
|---|---|
| Public name, public certificate authority | Yes. The TXT record goes in the public zone. |
| Internal host under a public domain (split DNS), public certificate authority | Yes. Only `_acme-challenge.<name>` has to be in the public zone. The host's address can stay in the private zone and is never published. Point the runner at the **public** zone. |
| Name with no public zone at all (`corp.internal`, `.local`) and a public certificate authority | No. No public certificate authority issues for such names. Use a private one. |
| Private ACME certificate authority that resolves names inside the network, with a private zone | Should work: Route 53 private hosted zones and Google private zones use the same settings, and Azure needs `private_zone`. Set `ca_bundle_file` for the authority. If the runner cannot resolve the private zone itself, set `dns_check` to `wait`. **Not tested** with a real private authority. |
| Name with no public zone, on your own name server, with a private ACME certificate authority | Should work with the `rfc2136` provider (Step 12-DDNS). **Not tested** with a real private authority. |
| Private certificate authority without ACME (Vault, AWS Private CA, Microsoft AD CS) | Built: Step 12-PCA. No DNS is involved. **Not tested** against a real Vault, AWS account or AD CS server. |

### Step 12a. Helper: create the key and signing request

```bash
sudo ./quarkshield-clm run --once --dir /etc/quarkshield-clm
```

Expected: `done     job job_…: new key kept on this host, signing request sent for portal.example.com`. The job moves to `KEY_READY`. The private key is in `/etc/quarkshield-clm/pending/<binding>/<job>/key.pem`, readable only by root. It is never sent anywhere.

### Step 12b. Runner: order the certificate

```bash
sudo ./quarkshield-clm run --once --dir /etc/quarkshield-clm
```

The runner checks the signing request against its own copy of the grant, creates the DNS record, waits for the certificate authority, removes the record and checks the certificate that comes back.

Expected: `done     job job_…: certificate issued, valid until …, fingerprint …`. The job moves to `ISSUED`.

### Step 12c. Helper: adopt the certificate the service uses today (once per service)

The web server must read its certificate and key through a link the helper controls. Do this once, before the first renewal.

```bash
sudo ./quarkshield-clm adopt --dir /etc/quarkshield-clm --binding <binding id> \
  --cert /etc/ssl/portal/fullchain.pem --key /etc/ssl/portal/privkey.pem
```

Expected: `Adopted.` and two paths under `/etc/quarkshield-clm/certs/<binding id>/current/`. The original files are not changed.

Then point the web server at those two paths, test its configuration and reload it yourself once:

```nginx
ssl_certificate     /etc/quarkshield-clm/certs/<binding id>/current/fullchain.pem;
ssl_certificate_key /etc/quarkshield-clm/certs/<binding id>/current/privkey.pem;
```

```apache
SSLCertificateFile    "/etc/quarkshield-clm/certs/<binding id>/current/fullchain.pem"
SSLCertificateKeyFile "/etc/quarkshield-clm/certs/<binding id>/current/privkey.pem"
```

The adopted pair is version `0001`. It is what the first renewal goes back to if something fails.

### Step 12d. Helper: commands for the web server (only if the built-in ones do not fit)

The grant names an action: `nginx.reload`, `apache.reload` or `none`. A job cannot supply a command. The helper has built-in commands for each action:

| Action | Test | Reload |
|---|---|---|
| `nginx.reload` | `nginx -t` | `systemctl reload nginx`, or `nginx -s reload` where systemd is not running |
| `apache.reload` | `apache2ctl configtest` or `apachectl configtest` | `systemctl reload apache2` or `httpd`, or a graceful restart where systemd is not running |
| `none` | none | none. The helper writes the files and you reload the service. |

Programs are looked for only in the system directories (`/usr/sbin`, `/usr/bin`, `/sbin`, `/bin`, `/usr/local/sbin`, `/usr/local/bin`). If yours are elsewhere, name the commands in `/etc/quarkshield-clm/helper.json`:

```json
{
  "actions": {
    "nginx.reload": {
      "test":   ["/opt/nginx/sbin/nginx", "-t"],
      "reload": ["/opt/nginx/sbin/nginx", "-s", "reload"]
    }
  }
}
```

A key exchange change (Step 15) uses two more commands of the `nginx.reload` action: `version` (built in: `nginx -V`), which says which OpenSSL the web server uses, and `dump` (built in: `nginx -T`), which prints the whole configuration. If you name your own commands for `nginx.reload`, add both:

```json
"version": ["/opt/nginx/sbin/nginx", "-V"],
"dump":    ["/opt/nginx/sbin/nginx", "-T"]
```

Each command is a program given by its full path and its arguments. No shell is used. Whoever can write this file chooses what the helper runs, so the helper refuses the file if other users can change it. Set its mode to `0600`.

### Step 12e. Helper: install, verify and clean up

Run the helper three times, or run it once without `--once` and let it continue.

```bash
sudo ./quarkshield-clm run --once --dir /etc/quarkshield-clm
```

| Run | Expected line | Job state |
|---|---|---|
| 1 | `done     job job_… (DEPLOY): certificate installed and the service reloaded, fingerprint …` | `DEPLOYED` |
| 2 | `done     job job_… (VERIFY): the service presents the new certificate, fingerprint …` | `VERIFIED` |
| 3 | `done     job job_… (CLEANUP): old files removed, job closed, fingerprint …` | `CLOSED` |

What each run does:

1. **Install.** Checks the certificate against the grant and the key this host holds. Writes both as a new version, switches the `current` link in one step, runs the web server's own configuration test, then reloads it.
2. **Verify.** Connects to the address and name in the grant and compares the fingerprint of what the server presents with the certificate it installed. It waits up to 10 seconds.
3. **Clean up.** Removes the copy of the key kept while the order ran. The previous version is kept for 7 days for a roll back, then removed with its key.

Check it yourself:

```bash
echo | openssl s_client -connect 127.0.0.1:443 -servername portal.example.com 2>/dev/null | openssl x509 -noout -fingerprint -sha256 -enddate
```

The fingerprint is the one in the job record, without the colons.

**What happens when something fails**

| What fails | What the helper does | Job state |
|---|---|---|
| The certificate does not match the grant or the key on this host | Changes nothing | `ROLLED_BACK` |
| The web server's configuration test fails with the new certificate | Puts the link back. The server was never reloaded. | `ROLLED_BACK` |
| The reload fails | Puts the link back, reloads, and checks the old certificate is presented | `ROLLED_BACK`, or `NEEDS_ATTENTION` if that check fails |
| The server does not present the new certificate | Puts the previous certificate back, reloads, and checks it is presented | `ROLLED_BACK`, or `NEEDS_ATTENTION` if that check fails |
| The same, but the previous certificate has expired, or there is none | Leaves the new files in place and does not go back | `NEEDS_ATTENTION` |
| The helper's own settings cannot be used (`helper.json`, program not found) | Changes nothing and keeps the issued certificate. Tries again later. | `RETRY_WAIT` |

`ROLLED_BACK` means the old certificate is in place. `NEEDS_ATTENTION` means a person must look at the host; no new job starts on that binding until an administrator has.

Once the install has started, an administrator can no longer cancel the job. The helper finishes or rolls back.

Without `--once`, `run` keeps going: it handles each job as it arrives and asks again every minute when none is waiting. `next-job` still exists; it checks one job and hands it back without doing anything.

### Step 12f. Automatic renewal and maintenance windows

Nothing has to be switched on. A binding renews by itself once all of these hold:

- The CLM license is active, the binding is not paused, and its grant is usable.
- The helper has reported the certificate that is installed. `quarkshield-clm run` does this when it starts, when the certificate changes, and once an hour. A binding with no certificate yet needs its first renewal started by hand (step 11), or the certificate in use adopted (step 12c).
- Only the share of the certificate's lifetime named in the grant is left, or the time the certificate authority suggested has come (see "Renewal timing from the certificate authority" below).

The server checks every five minutes. A renewal it starts is the same job as one started by hand, with trigger `expiry` (or `ari` when the certificate authority's window set the time), and passes the same checks.

See the schedule of each binding:

```bash
curl -sS $QS/api/clm/bindings -H "Authorization: Bearer $TOKEN"
```

Each binding has a `renewal` object:

| `status` | Meaning |
|---|---|
| `scheduled` | Not due yet. `dueAt` is when it will be. |
| `due` | Due. A renewal starts at the next check. |
| `in_progress` | A renewal is running. |
| `held` | Due, but held back. `reason` says why, and `heldUntil` says until when if that is known. |
| `off` | Will not start by itself. `reason` says why (paused, no grant, no installed certificate reported, license not active, and so on). |

The `renewal` object also has `timedBy` (`ari` or `lifetime`) and, when the certificate authority has answered, `renewalInfo` with the window, when it was last checked and the authority's explanation address if it gave one.

**Renewal timing from the certificate authority (ARI)**

Some ACME certificate authorities, Let's Encrypt among them, say when each certificate should be renewed (ACME Renewal Information, RFC 9773). They move that time forward when a certificate has to be replaced early, for example before a mass revocation. To use it, the approver sets `"use_ari": true` under `renewal` in the grant. Nothing is set on the runner.

- The runner asks the certificate authority about each installed certificate of the grants that name it. It asks as often as the authority says, between one hour and one day, and every six hours when the authority does not say. The question needs no account and no credential.
- The runner passes the window to the server. Each binding renews at its own fixed moment inside the window, so that many certificates do not renew at once.
- A window that has already passed means "renew now": the renewal starts at the next check. The weekly limit and the hold after a failure still apply.
- The window can also be later than the grant's share of lifetime. It is followed, but never later than the last tenth of the certificate's lifetime.
- The share of lifetime in the grant decides again when the authority has no renewal information, when the grant sets `use_ari` to `false`, when the connector is a private certificate authority, or when the runner has not refreshed the answer for three days.
- When the runner orders the new certificate it tells the authority which certificate the order replaces. If the authority refuses that link, the runner orders without it.

**A runner that stops part way through an order**

The runner keeps the address of an open order in `acme/orders/` in its directory. If the runner stops, loses its connection or is restarted, the next try of the same job picks that order up: names already proven are not proven again, and a certificate the authority has already issued is fetched, not issued a second time. A new order is placed only when the authority no longer has the order, the order has failed, or the note is for another signing request, account or certificate authority. Notes are removed when the certificate arrives, and after two weeks otherwise.

**When a due renewal is held back**

| Cause | Wait |
|---|---|
| The last renewal failed or was rolled back | 1 hour, doubling for each failure in a row, at most 1 day |
| The last renewal was cancelled | 1 day. To stop for longer, pause the binding. |
| The grant's weekly limit is used up | Until an earlier renewal is more than 7 days old |
| A renewal needs attention | Until an administrator cancels that job |

**Maintenance windows**

A window names the days it starts on and a start and end time, all in UTC:

```json
"maintenance_windows": [ { "days": ["SAT", "SUN"], "start_utc": "01:00", "end_utc": "05:00" } ]
```

- The key, the signing request and the order go ahead at any time. Only the install step waits for a window.
- A window whose end is earlier than its start runs past midnight and belongs to the day it starts on.
- Once the helper has started the switch, verify, roll back and cleanup run to the end, even if the window closes.
- A waiting job is in state `ISSUED` and shows `waitingForWindowUntil`.
- Windows apply to renewals started by hand as well. To install outside a window, the approver signs a new grant.
- The server holds the job back, and the helper checks the window again against its own copy of the grant. A helper asked at the wrong time answers `outside_window` and installs nothing.

Expected with a certificate that is already past its renewal point: within five minutes a job with `"trigger":"expiry"` and `"createdBy":"scheduler"` appears in `GET /api/clm/jobs`, and the audit log has `JOB_SCHEDULED` with actor `system`.

To leave every renewal to be started by hand on a server, set `CLM_SCHEDULER=off` in its environment.

### Step 13. Tenant administrator: export the audit log

```bash
curl -sS $QS/api/clm/audit/export -H "Authorization: Bearer $TOKEN" > clm-audit.json
./quarkshield-approver verify-audit --in clm-audit.json
```

Expected: the checker reports that every event links to the one before it. The first event is `LICENSE_GRANTED`. A finished renewal adds `KEY_GENERATED`, `CERT_ORDERED`, `CERT_ISSUED`, `CERT_DEPLOYED`, `CERT_VERIFIED` and `JOB_CLOSED`.

A job that has not reached the install step can still be cancelled with `POST /api/clm/jobs/<job id>/cancel`.

### Step 14. Revoke a certificate

Revoking tells the certificate authority that a certificate must no longer be trusted, for example because its private key may be known to someone else. **It cannot be undone.** For that reason a grant never allows it, and the console cannot order it. The approver signs a separate order for one certificate.

| Who | Does what |
|---|---|
| Approver | Signs a revocation order for one certificate of one binding. |
| Tenant administrator | Uploads the order. The server checks the signature and stores it. |
| Runner | Checks the order against the approver key it pinned at enrollment, then asks the certificate authority with the account that ordered the certificate. |
| Helper | Fetches the orders for its bindings, checks each signature, and never puts a revoked certificate back in service. |

**1. Approver: sign the order.** The approver needs the binding's signed grant (it names the tenant, the binding and the certificate authority) and the certificate itself.

```bash
./quarkshield-approver sign-revocation --key approver.key \
  --grant grant.signed.json --cert old-cert.pem \
  --reason key_compromise --out revocation.signed.json
```

The tool shows the certificate's names, serial number and fingerprint, says that this cannot be undone, and asks before it signs.

| Option | Meaning |
|---|---|
| `--reason` | `key_compromise`, `superseded`, `cessation_of_operation` or `unspecified`. Required. |
| `--valid-days` | How long the order may wait for a runner: 1 to 30 days, 7 when left out. |
| `--even-if-in-use` | Needed to revoke the certificate the service presents **today**. Browsers will start to refuse the site. Renew the binding first whenever you can, then revoke the old certificate without this option. |

**2. Tenant administrator: upload the order.** In the console: **Certificates → Automation → Revocations → Upload a signed revocation order**. Or with the API:

```bash
curl -sS -X POST $QS/api/clm/revocations -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"order\": $(cat revocation.signed.json)}"
```

The server finds the certificate in the binding's own records (the installed certificate, or one a renewal job issued). For a certificate it has no record of, send it along as `"certificate_pem"`.

The upload is refused when:

- the order is not signed by an active approver key of this tenant, names another tenant or an unknown binding, or has expired;
- the certificate is not the one the order names (fingerprint and serial number are both compared);
- the service presents this certificate today and the order was signed without `--even-if-in-use`;
- an order for the same certificate is already waiting.

Uploading needs an active license. Withdrawing an order does not.

**3. Runner: carry it out.** Nothing to do by hand. A running `quarkshield-clm run` looks for revocation orders before renewal jobs. It refuses an order that does not verify, is for a binding whose grant does not name this runner, names a certificate authority the runner is not set up for, or does not match the certificate. Expected output:

```text
done     revocation rev_3f9c… : the certificate authority accepted the request for 5b1e…
```

`GET /api/clm/revocations` then shows `"state":"REQUESTED"`. This means the certificate authority **accepted the request**. Whether the authority has then **published** the revocation is a separate fact, shown under `confirmation` (part 5 below).

| State | Meaning |
|---|---|
| `QUEUED` | Stored. Waiting for the runner, or for the next try after a failure. |
| `REQUESTED` | The certificate authority accepted the revocation, or said the certificate was revoked already. |
| `FAILED` | Not revoked by this order: the runner refused it, the authority refused it, it was tried six times, or it expired while waiting. |
| `CANCELLED` | Withdrawn by a tenant administrator before a runner carried it out. |

An order that is still `QUEUED` can be withdrawn with `POST /api/clm/revocations/<order id>/cancel`, or with **Withdraw** in the console. An accepted revocation cannot.

**4. Helper: no roll back to a revoked certificate.** The helper fetches the orders for its bindings every 15 minutes while `quarkshield-clm run` is running, checks each one against the pinned approver key, and keeps the fingerprints in `<state dir>/revoked/<binding id>.json`. That list only grows. From then on, when an install fails:

- if the previous certificate is **not** revoked, the helper goes back to it, as before (`ROLLED_BACK`);
- if it **is** revoked, the helper does not put it back. The job ends in `NEEDS_ATTENTION` with the reason `old_certificate_revoked`, and a person decides.

**5. Runner: confirm that the revocation is published.** Nothing to do by hand. After the authority accepts a request, a running `quarkshield-clm run` looks for the certificate in the revocation list (CRL) that the certificate itself names. It fetches the issuer's certificate from the address in the certificate, checks that it signed the certificate, checks that the list is signed by that issuer, and looks for the serial number. The server never fetches these addresses; only the runner does, and only from the certificate the approver's signed order names.

Expected output, first while the authority has not published yet, then once it has:

```
checked  revocation rev_3f9c… : not_yet: the list issued 2027-01-04T10:00:00Z does not hold the certificate
checked  revocation rev_3f9c… : published in http://crl.example-ca.org/7.crl, revoked 2027-01-04T09:41:12Z
```

The first look is 15 minutes after the authority accepted the request (at once when it said the certificate was revoked already). The wait then doubles each time, up to 12 hours, for 7 days. `GET /api/clm/revocations` and the console's **Revocations** section show the result:

| `confirmation.state` | Console shows | Meaning |
|---|---|---|
| `PENDING` | Requested, not yet confirmed | The runner is still looking. `nextCheckAt` says when it looks again. |
| `CONFIRMED` | Revoked and confirmed | The serial number is in a list signed by the issuer. `revokedAt` is the date in the list, `source` the list. |
| `NOT_PUBLISHED` | Requested, cannot be confirmed | The certificate names no revocation list. |
| `UNCONFIRMED` | Requested, not confirmed | Not seen in a list within 7 days. Ask the certificate authority. |
| `EXPIRED` | Requested, expired before confirmed | The certificate expired first. Authorities leave expired certificates out of their lists. |

The result is what the runner reports. The server records it and does not fetch the list itself.

The audit log gets `REVOCATION_ORDERED`, `REVOCATION_LEASED` and `REVOCATION_REQUESTED` (or `REVOCATION_RETRY`, `REVOCATION_REFUSED`, `REVOCATION_FAILED`, `REVOCATION_CANCELLED`), and then one of `REVOCATION_CONFIRMED`, `REVOCATION_NOT_PUBLISHED`, `REVOCATION_UNCONFIRMED` or `REVOCATION_CHECK_ENDED`. A look that found nothing yet is not logged. The log holds the fingerprint and serial number, never the certificate.

Limits:

- ACME certificate authorities only. An order for a certificate from Vault, AWS Private CA or AD CS is refused by the runner with `revocation_not_supported`.
- The runner must still hold the ACME account that ordered the certificate. Revoking with the certificate's own private key is not built.
- One approver signs. A second approver for revocation is not built.
- Confirmation reads revocation lists (CRL) only. OCSP is not queried: a certificate that names an OCSP responder and no list is shown as "cannot be confirmed".
- Confirmation needs the issuer's certificate address in the certificate (the "CA Issuers" entry), and a list signed by that same issuer. A list signed by a separate list-signing key is not accepted.

### Step 15. Turn on hybrid key exchange for a listener

A certificate proves who the server is. The key exchange decides whether traffic recorded today can be read later by a quantum computer. A hybrid key exchange (a classical group together with ML-KEM) protects that traffic. It is a setting of the web server, not of the certificate, so it has its own binding, its own grant and its own jobs. The certificate in use is not touched.

| Who | Does what |
|---|---|
| Approver | Signs a key exchange grant for one listener: which profile, and whether older clients may still connect. |
| Tenant administrator | Creates a binding for the listener, uploads the grant, and starts the change with **Apply now**. |
| Helper | Writes one line into a file of its own, tests and reloads the web server, makes two test handshakes, and puts the old setting back if a check fails. |
| Runner | Nothing. No certificate authority is involved, and the grant names no runner. |

What a key exchange grant can ask for:

| Profile | Classical clients | The helper writes |
|---|---|---|
| `kex-hybrid-default` | `allowed` | `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` |
| `kex-hybrid-default` | `refused` | `ssl_ecdh_curve X25519MLKEM768;` |
| `kex-cnsa2` | `allowed` | `ssl_ecdh_curve SecP384r1MLKEM1024:secp384r1;` |
| `kex-cnsa2` | `refused` | `ssl_ecdh_curve SecP384r1MLKEM1024;` |

A grant names a profile. It cannot carry groups, a directive or a path of its own: such a grant is refused by the approver tool, by the server and by the helper.

With `refused`, a client that does not support the hybrid group cannot connect at all. Use `allowed` unless you know every client.

Requirements on the web server: Nginx, built against OpenSSL 3.5 or later. The helper checks this and changes nothing on an older one. CLM does not upgrade system libraries. Apache, HAProxy, Envoy and SSH are not built.

**1. Tenant administrator: create a binding for the listener.** Managed certificates, **Add a certificate**, on the helper of that web server. Give it a name that says what it is, for example "portal listener key exchange". A binding is for a certificate or for a key exchange, never both: a listener that also has its certificate under automation has two bindings. A key exchange binding counts against the license like any other.

**2. Approver: write and sign the grant.**

```bash
quarkshield-approver example-grant --kind key-exchange > kex-grant.json
```

Fill in `tenant`, `binding_id` and `device_key_sha256` from **Copy details for the approver**, every host name served on the listener in `names`, the listener's address and one of its names under `target.verify`, the profile, and `classical_clients`. Then:

```bash
quarkshield-approver sign-grant --key approver.key --in kex-grant.json --out kex-grant.signed.json
```

The tool shows what is being authorized, including the exact groups and what happens to older clients, and asks before it signs.

**3. Tenant administrator: upload the grant** (Managed certificates, **Upload a signed grant**). The binding then shows **Hybrid key exchange** and **Not applied yet**. No runner has to be enrolled.

**4. Helper: fetch the grant and prepare the file.**

```bash
sudo quarkshield-clm sync-grants --dir /etc/quarkshield-clm
sudo quarkshield-clm kex-setup --dir /etc/quarkshield-clm --binding <binding id>
```

`kex-setup` creates `/etc/quarkshield-clm/kex/<binding id>/nginx.conf`, which sets nothing yet, and prints one line:

```text
include /etc/quarkshield-clm/kex/<binding id>/nginx.conf;
```

Add that line once, inside the **default** `server` block of the listener's address and port: the first `server` block listed for it, or the one marked `default_server`. Nginx takes the key exchange groups from that block only, and they then hold for every name served on that address and port. Remove any `ssl_ecdh_curve` line, and any `ssl_conf_command Groups` or `Curves` line, from your own configuration. Then run `nginx -t` and reload Nginx yourself. This is the only time you edit your configuration: the helper never does.

To see what the listener does today, without changing anything:

```bash
sudo quarkshield-clm kex-status --dir /etc/quarkshield-clm --binding <binding id>
```

**5. Tenant administrator: start the change.** Open the binding, **Apply now**, then confirm. A key exchange change never starts by itself. It waits for a maintenance window of the grant, like the install step of a renewal.

**6. Helper: apply, check, clean up.** With `quarkshield-clm run` running, or three runs of `run --once`:

| Run | Expected line | Job state |
|---|---|---|
| 1 | `done     job job_… (DEPLOY): key exchange groups written and the web server reloaded, hybrid group …` | `DEPLOYED` |
| 2 | `done     job job_… (VERIFY): the listener negotiates the hybrid group, and classical clients are treated as the grant says, hybrid group …` | `VERIFIED` |
| 3 | `done     job job_… (CLEANUP): record of the previous setting removed, job closed, hybrid group …` | `CLOSED` |

The check is two real TLS handshakes with the listener named in the grant. One offers only the hybrid group and must end with that group. The other offers only classical groups: it must connect when the grant allows classical clients, and must be turned away when the grant refuses them.

Check it yourself from another machine with OpenSSL 3.5 or later:

```bash
openssl s_client -connect portal.example.com:443 -groups X25519MLKEM768 </dev/null 2>/dev/null | grep "Negotiated TLS1.3 group"
```

What the helper does when something is wrong:

| What is wrong | What the helper does | Job state, reason |
|---|---|---|
| `kex-setup` was never run | Changes nothing | `ROLLED_BACK`, `kex_file_missing` |
| The file is not included in the configuration | Changes nothing | `ROLLED_BACK`, `kex_file_not_included` |
| The groups are also set somewhere else in the configuration | Changes nothing, and names the file and line | `ROLLED_BACK`, `kex_set_elsewhere` |
| The web server's OpenSSL is older than 3.5 | Changes nothing | `ROLLED_BACK`, `openssl_too_old` |
| The configuration test fails with the new line | Writes the old content back. The server was never reloaded. | `ROLLED_BACK`, `config_test_failed` |
| The reload fails | Writes the old content back and reloads | `ROLLED_BACK`, `reload_failed`, or `NEEDS_ATTENTION` if that reload fails too |
| The listener does not negotiate the hybrid group, or treats classical clients differently from the grant | Writes the old content back and reloads | `ROLLED_BACK`, `kex_not_as_granted` |

In this table `ROLLED_BACK` means the listener is as it was before the job. The console shows the reason on the change and under **Needs attention**.

To change the profile, or to stop turning older clients away, the approver signs a grant with the next version number for the same binding, and an administrator chooses **Apply now** again. To go back to your own setting, pause the binding, remove the include line and reload Nginx.

The audit log gets `JOB_SCHEDULED`, `KEX_APPLIED`, `KEX_VERIFIED` and `JOB_CLOSED` (or `JOB_ROLLED_BACK`, `JOB_NEEDS_ATTENTION`), with the profile and the group.

Limits:

- Nginx only, and only the groups of the two profiles above.
- The check is made from the helper's own host, to the address in the grant. It does not show what a client sees through a load balancer or a CDN in front of the web server.
- With several `server` blocks on one address and port, Nginx takes this setting only from the default server of that address and port, and it then holds for every name served there. This was seen on Nginx 1.31.11. An include in another block passes `nginx -t` and has no effect: the check then fails, the change is rolled back, and the recorded reason says to move the include to the default server.
- A recent Nginx on a recent OpenSSL already offers X25519MLKEM768 beside the classical groups without any setting (seen on Nginx 1.31.11 with OpenSSL 4.1.1). On such a server `kex-status` can report "As granted" for `kex-hybrid-default` with classical clients allowed before any change. The change then pins the groups in the configuration; it matters most for `kex-cnsa2` and for turning classical clients away.
- The helper refuses when `ssl_ecdh_curve` (or `ssl_conf_command Groups` or `Curves`) appears anywhere else in the configuration, even in the block of another listener. One web server therefore has one key exchange setting under CLM.
- The scanner's own TLS probe (Fleet, network probe) reports the group a listener negotiates. It is separate from this check and is not updated by it.

### Step 16. Replace certificates now (emergency rotation)

Use this when a private key may be known to someone else, or when the certificate authority tells you it is about to revoke certificates. An emergency rotation replaces the certificates of the bindings you choose **now**. It differs from a normal renewal in three ways, and in nothing else:

| | Normal renewal | Emergency rotation |
|---|---|---|
| Maintenance windows of the grant | The install waits for one | Skipped |
| Weekly order limit of the grant (`max_orders_per_7_days`) | Applies | Skipped, and not counted against later renewals |
| A renewal already running on the binding | Blocks a new one | Is cancelled, unless the helper is switching certificates at that moment |

Everything else still comes from the binding's grant: the names, the key rules, the reload action and the check that the service presents the new certificate. A new private key is always created.

Skipping a window is the approver's decision, so the approver signs an order for it. The console stores the order and starts the jobs. It cannot write one, and it cannot give a job this standing by itself: each helper and runner checks the order against the approver key it pinned, and refuses an emergency job that comes without an order naming its binding and its grant version.

| Who | What |
|---|---|
| Tenant administrator | Chooses the certificates in the console, sends the command to the approver, uploads the signed order. |
| Approver | Signs one order for those bindings. |
| Helper and runner | Check the order, then carry out the usual steps without waiting for a window. |

**1. Tenant administrator: prepare the command.** In the console: **Certificates → Automation → Emergency rotation → Prepare an order for your approver**. Tick the certificates, choose the reason, and copy the command. The console only writes the command text.

**2. Approver: sign the order.** Give the signed grant file of each binding, once for each:

```bash
./quarkshield-approver sign-emergency --key approver.key --reason key_compromise \
  --grant grant-web04.signed.json --grant grant-web05.signed.json \
  --out emergency.signed.json
```

The tool shows each binding with its names and its certificate authority, and asks before it signs.

| Option | Meaning |
|---|---|
| `--reason key_compromise` | A private key may be known to someone else. **The helper never puts the old certificate back** (see part 5). |
| `--reason ca_incident` | The certificate authority is replacing certificates. A failed install rolls back as in a normal renewal. |
| `--grant` | The binding's signed grant. It must be the newest version: the order names the grant ID and version, and is refused once a newer grant is uploaded. Up to 50 bindings in one order. |
| `--backup-ca` | Order from the `backup_connector` each grant names instead of its usual connector. Refused when one of the grants names none. |
| `--valid-days` | How long the order stays usable, 1 to 7 days. Default 2. |

**3. Tenant administrator: upload the order.** In the console: **Emergency rotation → Upload a signed emergency order**. Or with the API:

```bash
curl -sS -X POST $QS/api/clm/emergency-orders -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"order\": $(cat emergency.signed.json)}"
```

Expected: `201` and one job for each binding. **An order is taken whole or not at all.** If one binding cannot start, nothing starts, and the answer lists the reason for each such binding under `problems`.

| Refused when | Answer |
|---|---|
| The order is not signed by an active approver key of this tenant, was changed after signing, is for another tenant, or has run out | `400` |
| It names a binding this tenant does not have | `400` |
| It was signed against an older or another grant | `409`, "signed against grant … version …" |
| It asks for the backup authority and a grant names none | `409` |
| A binding is paused, its helper is revoked, or no runner in its grant is active | `409` |
| The helper is switching certificates for another job right now, or a job stopped and needs a person | `409`. Wait for the first, close the second, then upload the same file again. |
| An emergency rotation is already running on a binding | `409` |

Uploading the same file a second time changes nothing and answers `200`.

**4. Helper and runner: carry it out.** Nothing to do by hand. A running `quarkshield-clm run` is handed emergency jobs before any other job. Expected output on the helper at the install step:

```
emergency job job_7c1e… : order emg_41ab… (key_compromise) skips the maintenance windows of the grant
done     job job_7c1e… (DEPLOY): certificate installed and the service reloaded, fingerprint 9d02…
```

The console shows the order under **Emergency rotation** with one line for each certificate, and each job under **Renewals** marked "Emergency rotation".

A device refuses the job (`JOB_REFUSED_BY_DEVICE`, the job then needs attention) when the order does not verify against its pinned approver key, does not name the binding, names another grant version than the one the device holds, or has run out before the install. A helper or runner from before this feature refuses every emergency job with "an emergency job needs an order signed by the approver": update the tools first.

**5. With `key_compromise`: the old certificate is never put back.** Before the helper switches, it writes the fingerprint of the certificate in use to `<state dir>/compromised/<binding id>.json`. That list only grows. From then on:

- if the service's configuration test or reload fails with the new certificate, the helper leaves the new files in place and does **not** point the service back at the old ones. After a failed test the service was not reloaded and still runs with the old certificate in memory;
- if the service does not present the new certificate afterwards, the helper does not go back either;
- in each case the job ends in `NEEDS_ATTENTION` with the reason `old_key_compromised`, and a person looks at the web server;
- once the new certificate is verified, the cleanup step removes the old version and its key from the host at once, instead of keeping it for a possible roll back.

The same holds for every later renewal of that binding: a certificate on this list is never restored.

**6. Revoke the old certificates.** An emergency rotation does not revoke anything. When the new certificates are in service, the approver signs a revocation order for each old one (Step 14, without `--even-if-in-use`, because the old certificate is no longer the one in use).

The audit log gets `EMERGENCY_ORDERED` (the reason, the binding IDs, the approver key), then for each binding the usual job events, with the order ID on `JOB_SCHEDULED`. A renewal that gave way gets `JOB_CANCELLED` with the order ID.

**Limits today**

- A list of bindings only. "Every binding under one certificate authority" is not built: tick them in the console.
- The grant approves the backup authority by its connector name. Where that connector points is set in the runner's `runner.json`, as for every connector; the grant does not hold the backup's address.
- One approver signs. A second approver for emergency orders is not built.
- The order does not move a paused binding, and it does not override a job that needs a person.
- Key exchange grants are not part of an emergency order.
- Hosts that share a name are rotated all at once, not one canary first. Rollout groups are not built.

---

## 5. License checks to run

Run these after section 4. "Refused" means HTTP 403 unless another code is given.

| # | Do this | Expected |
|---|---|---|
| L1 | Before any license: `GET /api/clm/license` as the tenant | 200, state `none` |
| L2 | Before any license: `GET /api/clm/approver-keys` | Refused, `licenseState` is `none` |
| L3 | Grant a license as a tenant administrator or a support role | Refused |
| L4 | Grant with `{"plan":"trial"}`, or `maxBindings` 0, or an end date in the past | 400 with a plain reason |
| L5 | Switch `clm` on through the add-on route | 400, points to the CLM license |
| L6 | Grant a pilot with 1 binding and 2 devices, then create a third enrollment code while two are unused | 409, code `CLM_LICENSE_LIMIT` |
| L7 | Create a second binding with a 1-binding license | 409, code `CLM_LICENSE_LIMIT` |
| L8 | Raise the limit, then repeat L7 | 201 |
| L9 | Suspend with no reason | 400 |
| L10 | Suspend, then read keys, devices, bindings, jobs and the audit export | All 200 |
| L11 | While suspended: new enrollment code, binding, grant, job | All refused, `licenseState` is `suspended` |
| L12 | While suspended with a job running: `quarkshield-clm status` on the helper | Works |
| L13 | While suspended: cancel the job, then `quarkshield-clm status` | Cancel is 200, then the device is told the license is suspended |
| L14 | Resume, then `quarkshield-clm status` | Works |
| L15 | Withdraw, then try to resume | 409 |
| L16 | Save the license dialog again after a withdrawal | License is active again |
| L17 | Let the license reach its end date | State `expired`, reads work, new work is refused |
| L18 | Make the license smaller than what is in use | Saved, `overLimit` is true, existing bindings stay, new ones are refused |
| L19 | Sign in as another customer and ask for `/api/clm/license?tenant=acme` | Refused |
| L20 | Export the audit log and run `verify-audit` | Valid, and every license change is listed with the administrator's email |

---

## 6. What was tested, and how

On a local server with a throwaway database, with the real `quarkshield-approver` and `quarkshield-clm` tools: every row of section 5 and steps 1 to 13 of section 4 passed. The automated server tests cover the license state rules and the reading of a grant request.

Ordering was tested against a pretend certificate authority and pretend Cloudflare, Route 53, Azure DNS (public and private zones, with Microsoft Entra ID sign-in) and Google Cloud DNS (with Google's token service) that run on the test machine. The pretend Route 53 checks every request's signature with its own code, the pretend Google checks the signed statement, and the AWS signing code also reproduces the worked example in the AWS documentation. It was **not** tested against Let's Encrypt or any other real certificate authority, against any of the four real DNS services with a valid credential, or on a real EC2, Azure or Google VM using its machine identity.

Updates to your own name server (RFC 2136) were tested against a pretend name server on the test machine that checks the TSIG signature, the key, the clock and the zone, and signs its answers. To check that the pretend server behaves like a real one, BIND's own `nsupdate` was run against it with SHA-256 and SHA-512 keys: it added and removed a record, accepted the pretend server's signed answers, and was refused with a wrong secret. The runner was **not** tested against a real BIND, Knot, PowerDNS or Infoblox server.

The three private certificate authority connectors were tested against pretend Vault, AWS Private CA and AD CS services on the test machine: a full order through each, AppRole and token sign-in, a namespace, the AWS request signature and its wait for a certificate, the AD CS certificate chain format, and the refusals (wrong credential, sealed Vault, denied, held for approval, a certificate with an extra name or another key). The AWS and Vault request fields were checked against their published API references. They were **not** tested against a real Vault server, a real AWS account or a real AD CS server; the AD CS pages in particular are written from how web enrollment is known to behave, not from a run.

HTTP validation was tested against the pretend certificate authority, which fetches the answer over real HTTP on the test machine the way a certificate authority does: a full order in each of the three modes (a file server over the web root, the runner's own listener, and a web server that answers by itself), with the runner started under a tight umask, and the refusals (a wildcard, a missing web root, a port already in use, a web server that answers something else, nothing listening). Account binding was tested against the same pretend authority, which checks the binding's signature, key ID, address and account key and accepts each key once: a first order that binds, a second order that finds the account without sending the key again, the three signature strengths, and the refusals (wrong key, unknown key ID, used key, unreadable or malformed key file, no `eab` part when one is demanded). Both sides of these two checks are QuarkShield code. They were **not** tested against Let's Encrypt, ZeroSSL or any other real certificate authority, against another ACME implementation, on port 80, or with a real Nginx or Apache serving the answer; the Nginx lines in Step 12-HTTP were not run.

Renewal timing from the certificate authority was tested in three parts. The runner's side ran against the pretend certificate authority: the certificate's name is worked out as in the example of RFC 9773, the window and the wait are read, a window that runs backwards is refused, and an order names the certificate it replaces and still goes through when the authority refuses that link. The server's rule is covered by automated tests: the moment inside the window, an earlier and a later window, the limit of the last tenth of lifetime, and an answer that has gone stale. The server's two new device calls, the stored columns and the scheduler were run against a throwaway PostgreSQL database with the functions called directly: a renewal started with trigger `ari` once the window had passed, and the runner's order step was handed the certificate it replaces. Picking up an order was tested against the pretend authority by cutting a run off at three points (after the order was placed, after one of two names was proven, and after the authority had issued): each time the next try used the same order and one certificate was issued. These were **not** tested with the real tools talking to a running server over the network, against Let's Encrypt or any other real certificate authority, or by stopping a real runner process.

Installing was tested with real Nginx 1.31.11 and real Apache 2.4.66 on macOS, run as an ordinary user on high ports, with the commands named in `helper.json`. It was **not** tested on Linux, as root, on port 443, or with the built-in `systemctl` commands.

Automatic renewal was tested on the same local server with the real tools and a 30-second check: two certificates past their renewal point were renewed without anyone starting a job, one of them waited in `ISSUED` for a window three days away, a new certificate was left alone, and a cancelled renewal was not started again. The window arithmetic is checked with the same cases on the server and in the helper. It was **not** tested over days of real time, on a real server's five-minute timer, or with the helper refusing an install that the server offered outside a window (the two would have to disagree about the time).

The customer's Cert Automation tab was clicked through in a browser on the same local server, with the test data left by the runs above: the four sections, pause and resume, an enrollment code, Renew now and Cancel, the refusal of a file that is not a signed grant, the read-only view of a user who is not an administrator, a suspended license and a tenant with no license. Registering an approver key, adding a certificate and uploading a valid grant were **not** clicked through in the browser; the same server calls are covered by the runs above.

The Certificates tab was checked in a browser on a local server with a throwaway database and the test data of the earlier runs: the Overview, Automation and Activity pages for a licensed customer, a link from the Overview to one certificate, the notice for a suspended license, an old link to the former Cert Automation tab, and a customer with no license, who gets no tab and is sent to Fleet Overview by a link to it. The Getting started list, a renewal in progress, the key types panel with certificates in it and the layout on a phone were **not** seen: the test data has none of the first three, and the console's left menu does not fold away at phone width.

Revocation was tested in four parts. The runner's side ran against the pretend certificate authority, which accepts a revocation only from the account that ordered the certificate: a first request, a second one answered "already revoked", an unknown reason, a certificate that is not the one ordered, and a private authority, which is refused. The helper's side ran with real files on the test machine: with the previous certificate on the revoked list, a failed check after the switch and a failed configuration test both ended in "needs attention" and the revoked certificate was not put back. The server's side ran against a throwaway PostgreSQL database with a real signature: the eight refusals at upload, one lease among eight runners asking at once, a retry, the report, a withdrawal, an order that expired, and the audit events. The signed order's rules are checked with the same 13 cases on the server and in the tools. Then Step 14 was run on a local server with the real `quarkshield-approver` and `quarkshield-clm` tools and the pretend certificate authority: two renewals, an order for the replaced certificate signed, uploaded and carried out, a second order answered "already revoked", the helper's revoked list, an order for the certificate in service refused without `--even-if-in-use` and accepted and withdrawn with it, an order changed after signing, another tenant, a user who is not an administrator, a runner set up for another address, and the audit log checked with `verify-audit`. The console's Revocations section was clicked through in a browser on the same server: the list, a file that is not a signed order, a refused order, an accepted order, Withdraw, and the Activity page. Confirmation was tested the same way: the runner's check against lists made in the tests (not there yet, there, signed by another authority, out of date, not a list, two lists, no list named, an expired certificate, a wrong issuer certificate), the server's schedule and records against a throwaway database, and Step 14 part 5 with the real tools against the pretend certificate authority, which publishes a list over plain HTTP: not published yet, published, already revoked, and a server that hands the runner a different certificate from the one in the signed order (the runner does not look it up). The console text for confirmation was type-checked and built but not looked at in a browser. It was **not** tested against Let's Encrypt or any other real certificate authority, with a helper that rolls back on a real web server while its previous certificate is on the revoked list (that part ran in the automated tests only), or with the read-only view and a stopped license in the browser.

Hybrid key exchange was tested in three parts. The helper's steps ran in automated tests against a real TLS listener (Go's own TLS library, which does X25519MLKEM768 and SecP384r1MLKEM1024) that takes its groups from the helper's file: all four profile and client combinations, every refusal before a change, a failing configuration test, a failing reload, a listener that does not take the setting, and a retry of the same job. The server's side ran against a throwaway database: a job that starts at the host step, waits for a window, is never handed to a runner, takes a group and never a certificate, and is recorded under its own event names. Then the whole path ran on a local server with the real tools and a real OpenSSL 3.6.4 TLS server (`openssl s_server`) standing in for the web server, with its groups read from the helper's file at each reload: 57 checks, among them the approver tool refusing a grant that carries its own groups, a change to each profile confirmed with OpenSSL's own client (`Negotiated TLS1.3 group: X25519MLKEM768`, then `SecP384r1MLKEM1024`), older clients turned away under a `refused` grant, a roll back when the server ignored the new setting, the refusals for a missing include and for groups set elsewhere, and a certificate grant refused for a key exchange binding. The console pages were clicked through in a browser on the same local server: the binding card, **Apply now**, **Cancel**, the list of changes and the Activity page.

Hybrid key exchange was then run against real Nginx 1.31.11 built with OpenSSL 4.1.1 on macOS, as an ordinary user on a high port, with the Nginx commands named in `helper.json`: 47 checks. Both profiles were applied, with classical clients allowed and refused, and each result was confirmed with OpenSSL's own client. The refusals for a missing file, a file that is not included and groups set elsewhere were read from the real `nginx -V` and `nginx -T` output. A configuration that Nginx itself rejects was refused before any change, and an include placed in a server block that is not the default one was rolled back. It was **not** run on Linux, as root, on port 443, with the built-in `nginx` commands (they call `nginx` with no `-c`), or on Nginx built with OpenSSL 3.5 to 3.6.

Not tested:

- The switch and the details dialog were clicked through on a local server only, not on production.
- Either tool on a real Windows or Linux host.
- Any of this on the production server. The license table is created on the next deploy.

**Emergency rotation (Step 16)** was run with the real tools against a local server and two pretend certificate authorities: an order for two bindings while a window was closed and the weekly limit was used up; the renewal in progress giving way; the old certificate recorded as compromised and its version removed; the backup authority; a newer grant; and a device refusing a job without an order, with another binding's order, with an order on an ordinary job, and with an order changed on the server. The audit log verified afterwards. The automated tests also cover a failed configuration test, reload and verification with a compromised old key.

Not tested: a real web server and a real certificate authority, the **Emergency rotation** screen in a browser (it compiles and builds; it was not clicked through), and more than two bindings in one order.

---

## 7. What cannot be tested yet

| Not built | Effect on testing |
|---|---|
| Windows and IIS | The helper installs only on Nginx and Apache, on Linux. |
| Hybrid key exchange on Apache, HAProxy, Envoy or SSH, and on a load balancer or CDN | Step 15 works on Nginx only. For anything else the scanner reports the group in use, and a person changes it. |
| Starting a key exchange change by itself, or checking afterwards that the setting is still in place | A change starts only with **Apply now**. If someone later removes the include line, nothing notices until the next change or `kex-status`. |
| Confirming a revocation from an OCSP answer | Confirmation reads the authority's revocation list (CRL) only. A certificate that names only an OCSP responder is shown as "cannot be confirmed". |
| A roll back check for certificates revoked outside QuarkShield | The helper knows only the revocations your approver ordered through QuarkShield. A certificate revoked directly at the authority can still be put back by a roll back. |
| Revocation at a private authority, revocation with the certificate's own key, a second approver for revocation | The runner refuses an order for Vault, AWS Private CA or AD CS. Revoke there with the authority's own tools. |
| DNS providers other than Cloudflare, Route 53, Azure DNS, Google Cloud DNS and a name server that takes TSIG-signed updates | Other DNS hosts need a CNAME from `_acme-challenge.<name>` into a zone at one of these. Kerberos-signed updates (GSS-TSIG, Active Directory "secure only" zones) are not built. |
| AD CS with Kerberos or NTLM sign-in, AD CS requests that wait for a CA manager, AD CS enrollment web services (CEP/CES), Vault sign-in other than AppRole or a token, EJBCA and other private authorities | AD CS needs Basic authentication over HTTPS and a template that issues at once. |
| Revoking the old certificate by itself after a renewal | The old certificate runs until it ends, unless the approver orders it revoked (Step 14). |
| Route 53 through an assumed role in another AWS account, AWS SSO profiles, Azure certificate credentials, Azure and Google workload identity federation | The runner uses a credentials file or the machine's own identity only. |
| Azure China, and clouds other than Azure public and Azure Government | Not supported. |
| HTTP validation through the helper on the web server, TLS-ALPN validation | With HTTP validation the runner itself must write into the web root or answer on port 80, or the web server must be set to answer by itself (Step 12-HTTP). The helper takes no part in the proof. |
| ML-DSA certificates from a private certificate authority | ML-DSA profiles fail with a clear reason. |
| Renewal information for private certificate authorities, and showing the authority's window in the console | ARI works with ACME connectors only. The console shows the reason and the due date; the window itself is in the `renewal` object of the API. |
| Starting the first certificate of a binding by itself | A binding with nothing installed and nothing adopted needs its first renewal started by hand. |
| A warning when the next window is after the certificate's end date | The schedule shows both dates; nobody is told. |
| Picking up a request to a private certificate authority after the runner stops part way | Only ACME orders are picked up. AWS Private CA returns the same certificate for a repeat within about five minutes; Vault and AD CS issue again. |
| Writing or signing a grant in the console | By design. The approver writes and signs the grant with `quarkshield-approver`; the console only uploads the signed file. |
| A console view of the audit log | The log can be exported as a file, not read on screen. |
| The tenant console on a phone-sized screen | The console's side menu covers the page at that width. This is so for every tab. |
| The two tools in the signed release download | Build them from the repository. |
| Deleting a binding | A binding counts against the license for good. |
| Second approver for production | The plan name does not change what is required. |
| Hardware-protected device keys | Device keys are files readable only by root. |
| License reminders before the end date | Nobody is told that a license is about to end. |
