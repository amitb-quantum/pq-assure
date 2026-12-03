# Hosting plan for the calibration server

Status: **approved by the owner on 2026-12-03; server created, hardened and set up the same day.** The
DNS record resolved from all four name servers at 13:41 Pacific time. Facts below the decision
were checked on 2026-12-03, before the server existed.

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
| Operating system image | Ubuntu 26.04 LTS (26.04.1 as delivered) |
| Server label | `pq-control` |
| SSH (Secure Shell) key | `~/.ssh/pq_control` on the operator's machine |
| Public IPv4 (Internet Protocol version 4) address | `192.155.85.186` |
| SSH host key (ED25519, a signature scheme) | `SHA256:H/A4WAPMEi1oGkpFqXUL7DYmPFwvwuovCzJfWdHK8iI` |
| DNS record | `A` record `pq`, no proxy; no `AAAA` record, on purpose |

The server also has a public IPv6 (Internet Protocol version 6) address. It has no DNS record and
is not written down here. The firewall rules are the same for both address families.

### Server identity

The owner read the host key fingerprint in Linode's browser console, a path separate from the
network connection being checked. The first connection from this project saw the same fingerprint.
If it ever differs, stop; do not accept the new key.

**The first login banner showed another machine's details** (address `50.116.57.194`, a 7.6 GB
(gigabyte) disk, a date of 12 November). This was not interception. The owner's explanation is
cached system information built into Linode's Ubuntu image: the host key matched the console, and
later logins show the correct values.

### Hardening

`control/harden.sh` does all of it, so the server can be rebuilt:

- A separate administrator account, `pqadmin`, with the same key. It has no password, so `sudo`
  does not ask for one: whoever holds the SSH key controls the server.
- SSH by key only. Root login and password login are off.
- Firewall: incoming connections only on ports 22, 80 and 443, for IPv4 and IPv6 alike. ICMP
  (Internet Control Message Protocol) and DHCP (Dynamic Host Configuration Protocol) address
  replies, which networking needs, are also let in.
- Security updates install by themselves, and the server restarts at 11:00 UTC (Coordinated Universal
  Time) when an update needs it. **Do not schedule a run around that time.**

Checked after a restart on 2026-12-03: these settings persisted, and the only service reachable
from outside the server was SSH. The IPv6 firewall was checked by reading its rules, not by
connecting over IPv6.

Linode's browser console still works if SSH access is ever lost.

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

## Rebuilding the server

Create the server as in the decision table, with the public half of the key in the provider's
SSH key field. Check the host key fingerprint in the provider's console (a new server has a new
one; record it here). Then, from the repository, with `ADDRESS` set to the new address:

```bash
scp -i ~/.ssh/pq_control control/harden.sh root@$ADDRESS:
```

```bash
ssh -i ~/.ssh/pq_control root@$ADDRESS ./harden.sh prepare
```

Copy the script to the new account and close root from there. This also shows that the new login
works before the old one is closed.

```bash
scp -i ~/.ssh/pq_control control/harden.sh pqadmin@$ADDRESS:
```

```bash
ssh -i ~/.ssh/pq_control pqadmin@$ADDRESS 'sudo ./harden.sh lockdown && sudo ./harden.sh status'
```
