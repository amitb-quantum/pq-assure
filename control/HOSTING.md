# Hosting plan for the calibration server

Status: **approved by the owner on 2026-12-03; setup waits for the DNS record.** Facts below the
decision were checked on 2026-12-03.

## Plain Language Summary

We want one small server of our own that accepts only post-quantum hybrid key exchange, so we can
check that pq-assure can say ACCEPT over the open internet. It is a known-good sample for testing
the tool. It is not a finding about any customer or other organisation.

It needs a rented server costing about 5 US dollars a month and one new line in the domain's
address book, naming `pq.quantum-clarity.com`.

## Decision

| Item | Value |
|------|-------|
| Provider | Akamai (Linode) |
| Region | Fremont, California |
| Plan | Nanode 1 GB |
| Cost | 5 US dollars a month, billed hourly and capped at 5 |
| Operating system image | Ubuntu 26.04 LTS |
| SSH (Secure Shell) key | `~/.ssh/pq_control` on the operator's machine |
| Public IPv4 address | not yet recorded |
| DNS record | `A` record `pq`, no proxy; no `AAAA` record, on purpose |

No paid add-on is to be enabled: no backups, extra addresses, load balancer, managed DNS or block
storage. The server must be rebuildable from `control/` alone. If anything seems to need a paid
add-on, stop and ask the owner.

## Server options

A VPS (Virtual Private Server) is a small rented virtual machine. All three below include a
public IPv4 (Internet Protocol version 4) address and offer Ubuntu 26.04 LTS (long-term
support), which ships OpenSSL 3.5, so nothing needs to be compiled.

| Option | Plan | Per month (USD, United States dollars) | Size | Ubuntu 26.04 confirmed from |
|--------|------|----------------------------------------|------|-----------------------------|
| Akamai (Linode) | Nanode 1 GB | 5 | 1 vCPU (virtual central processing unit), 1 GB (gigabyte) memory, 25 GB disk | the provider's public API (application programming interface): [images](https://api.linode.com/v4/images), [prices](https://api.linode.com/v4/linode/types) |
| Vultr | Cloud Compute, 1 GB (`vc2-1c-1gb`) | 5 | 1 vCPU, 1 GB memory, 25 GB disk | the provider's public API: [images](https://api.vultr.com/v2/os), [prices](https://api.vultr.com/v2/plans?type=vc2) |
| DigitalOcean | Basic droplet, 1 GB | 6 | 1 vCPU, 1 GB memory, 25 GB disk | the provider's [image list](https://docs.digitalocean.com/products/droplets/details/images/) and [prices](https://www.digitalocean.com/pricing/droplets); the image page carries an old "last verified" date |

Prices are before any tax. Backups are not needed, because the server is to be rebuilt from this
repository. Expect charges to continue while a server is only powered off; delete it to stop
them.

Recommendation: either 5-dollar option. There is no important difference for this purpose; take
Akamai (Linode) if you have no preference. DigitalOcean also has a 4-dollar plan with 512 MB
(megabytes) of memory, which is likely enough but leaves little room for system updates.

Hetzner was left out: the third-party price pages found put its smallest United States server
at about 21 dollars a month. Its prices were not checked at the source.

## Where the domain's DNS is managed

DNS (Domain Name System) is the internet's address book. `dig` is not installed on this machine,
so the same records were read with Windows `nslookup` and a short script.

| Question | Answer |
|----------|--------|
| NS (name server) records for `quantum-clarity.com` | `ns-cloud-a1` to `ns-cloud-a4`, all `.googledomains.com` |
| Registrar, from the public registry | Squarespace Domains II LLC |
| Cloudflare or another proxy in front of DNS | no |
| `pq.quantum-clarity.com` today | does not exist |
| CAA (Certification Authority Authorization) records | none, so Let's Encrypt may issue a certificate |
| DNSSEC (DNS Security Extensions) | not enabled |

**Inference, to be confirmed by you:** the records are edited in the Squarespace domains
dashboard. The name servers are Google's, which Squarespace has used since taking over Google
Domains, but Google's own cloud DNS service uses the same names, and no Squarespace help page
found settles it. To confirm: open <https://account.squarespace.com/domains>, choose
`quantum-clarity.com`, then DNS. If the existing website records are listed there, that is the
right place. If they are not, stop and tell me.

## The record to create

Create it after the server exists, because it needs the server's address.

| Type | Name (host) | Value | TTL (time to live) |
|------|-------------|-------|--------------------|
| `A` | `pq` | the server's public IPv4 address | default, or the shortest offered |

Steps in Squarespace, from [its help page](https://support.squarespace.com/hc/en-us/articles/31119879125645):
open the domain, DNS, DNS Settings, Custom Records, Add record, type `A`.

- **No proxy and no CDN (Content Delivery Network).** The record must point straight at the
  server. A proxy would end the TLS (Transport Layer Security) connection itself and could
  accept classical key exchange, which would make the test meaningless.
- **No `CNAME` (alias) record and no `AAAA` (IPv6 address) record for `pq`.** With one address,
  every try reaches the same server the same way, and a difference between IPv4 and IPv6 cannot
  cause a mixed result. The consequence is that IPv6 is not tested.
- Do not change the existing records for the website or for mail.

## What to do next

1. Choose an option.
2. In WSL (Windows Subsystem for Linux), make an SSH (Secure Shell) key used only for this
   server. It has no passphrase, so that setup can run unattended; delete it when the server is
   deleted.

```bash
ssh-keygen -t ed25519 -f ~/.ssh/pq_control -C pq-control -N ""
```

3. Show the public half, and paste it into the provider's SSH key field when creating the
   server. Never paste the file without `.pub` anywhere.

```bash
cat ~/.ssh/pq_control.pub
```

4. Create the server: Ubuntu 26.04 LTS x64, the 1 GB plan, any United States region, no extras.
5. Create the `A` record above.
6. Tell me the server's IPv4 address and that the key is `~/.ssh/pq_control`.

Setup will then disable root login, so the first connection (as the provider's initial `root`
user) is used to create a separate administrator account before root is shut off.

## Rule changes needed on approval

`AGENTS.md` currently forbids paid services and limits public probing to the first demo. Once you
approve, I will record there that this one server is allowed, and that it may receive the setup
checks and the single pre-registered run.
