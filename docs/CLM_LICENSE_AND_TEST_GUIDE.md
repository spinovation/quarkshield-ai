# Certificate automation (CLM): license, enable and test

This guide is for two people:

- the **platform administrator** who licenses certificate automation for a customer, and
- the **tester** (or the customer's administrator) who sets it up and checks that it works.

It covers what exists today. **Today the product does not renew a real certificate.** It sets up who may approve, which devices take part, what each renewal is allowed to do, and it runs a renewal job through its steps. The devices check each step but do not yet create keys, order from a certificate authority or reload a web server. Section 7 lists what cannot be tested yet.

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
- pause a binding, cancel a job, revoke a device, revoke an approver key.

It cannot register an approver key, create an enrollment code, enroll a device, create a binding, upload a grant or start a renewal.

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

### Step 12. Helper: fetch the job

```bash
sudo ./quarkshield-clm next-job --dir /etc/quarkshield-clm
```

Expected:

```text
valid    job job_…: step GENERATE_KEY_AND_CSR for bnd_…, under grant version 1
This build checks jobs but does not carry them out yet. Handing the job back.
```

On the runner the same command prints `No job is waiting for this device.`, because the first step belongs to the helper.

This is as far as today's build goes on a real host.

### Step 13. Tenant administrator: cancel the job and export the audit log

```bash
curl -sS -X POST $QS/api/clm/jobs/job_…/cancel -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{}'
curl -sS $QS/api/clm/audit/export -H "Authorization: Bearer $TOKEN" > clm-audit.json
./quarkshield-approver verify-audit --in clm-audit.json
```

Expected: the checker reports that every event links to the one before it. The first event is `LICENSE_GRANTED`.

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

Not tested:

- The switch and the details dialog were clicked through on a local server only, not on production.
- Either tool on a real Windows or Linux host.
- Any of this on the production server. The license table is created on the next deploy.

---

## 7. What cannot be tested yet

| Not built | Effect on testing |
|---|---|
| Devices carrying out the steps (key and signing request, order from the certificate authority, install, verify, roll back) | A job stops at the first step on a real host. No certificate is issued or installed. |
| Automatic start before a certificate expires | A renewal starts only when an administrator starts it. |
| Maintenance windows | The grant carries them; nothing enforces them. |
| Console screens for the customer's CLM work | Sections 4 and 5 use `curl`. |
| The two tools in the signed release download | Build them from the repository. |
| Deleting a binding | A binding counts against the license for good. |
| Second approver for production | The plan name does not change what is required. |
| Hardware-protected device keys | Device keys are files readable only by root. |
| License reminders before the end date | Nobody is told that a license is about to end. |
