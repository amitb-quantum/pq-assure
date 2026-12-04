# Limitations

## Plain Language Summary

A pq-assure receipt says what one server did for one observer at one time, under a rule written
down in advance. It does not say the server will keep doing it, that every copy of the server
does it, or that the person who ran the tool was honest.

## What a verdict does not mean

1. **One vantage point.** Another region, network, address family or time may see something else.
2. **Not a browser.** The connection requests are OpenSSL's, with a fixed list of options. A
   server can answer a browser differently.
3. **Small samples.** With back ends chosen independently at random, where a share behaves
   differently, five tries miss it with these chances. ACCEPT means "5 of 5 observed".

   | Share that differs | Chance five tries miss it |
   |--------------------|---------------------------|
   | 50% | 3% |
   | 20% | 33% |
   | 10% | 59% |
   | 5% | 77% |

4. **Not the future.** A signature identifies who adjudicated, not how the server will behave.
5. **Key agreement only.** A pass on P1 concerns protecting recorded traffic from later
   decryption. It says nothing about post-quantum authentication of the server.
6. **Server identity is not checked.** Certificates and names are not validated. An
   interception proxy could be what was actually adjudicated.
7. **Refusal covers only what was offered.** SSL (Secure Sockets Layer) 2 and 3, pre-shared keys,
   client-certificate methods, static DH (Diffie-Hellman), obsolete curves and `secp256k1` are
   not tried.
8. **Refusals are unauthenticated.** The refusal message arrives before encryption starts, so
   something on the network path could forge it. ACCEPT on P2 or P3 rests on such messages.

## What offline verification cannot establish

9. **Fabricated evidence.** The operator controls the machine and could write false message
   dumps and sign them. `verify` shows the receipt is consistent with the files, not that the
   server sent them.
10. **Cherry-picking.** Nothing stops many runs with only one receipt kept.
11. **Freeze before probe, to a third party.** Times come from the operator's clock. Publishing
    the claim hash somewhere dated before probing helps; the tool does not do it for you.
12. **Trusting the key.** `verify` needs the right public key, obtained some other way. Private
    keys are unencrypted files with no revocation.

## Where you may get ABSTAIN rather than an answer

- A server that requires a client certificate under TLS (Transport Layer Security) 1.2.
- A server that refuses by closing the connection instead of sending a refusal message.
- A server that refuses the ordinary (control) request, for example for an unknown server name.
- A server that only speaks TLS 1.0 or 1.1, for P1.
- An OpenSSL build whose connection request differs from the specified one.

## How much the checking has been checked

- The tests, the code and the list of planted faults were all written by the same AI (artificial
  intelligence) assistant from one specification. A fault nobody thought of is not in the list.
  There has been no independent code review or security audit.
- The prober and the verifier share one parser. Tests compare it with OpenSSL's own summary on
  local servers, which shows agreement on those cases only.
- Local test servers are all OpenSSL, and so is our own
  [calibration server](../demo/control/results.md). Other server software may behave in ways not
  covered.
- In the [public demo](../demo/results.md) all 45 handshakes completed. The only refusals read
  from a server outside this machine are the ten from our own
  [calibration server](../demo/control/results.md). No refusal from anyone else's server, and no
  timeout or disagreement from outside, has been read by the tool.
- Tested on one machine: Ubuntu 26.04 under Windows Subsystem for Linux, with OpenSSL 3.5.5.
  There is no continuous integration.
- No third-party secondary-evidence format is interpreted; the adapter is a stub.

## Out of scope in version 0.1.1

SSH (Secure Shell), QUIC and so HTTP/3 (Hypertext Transfer Protocol version 3), source code,
data at rest, certificate migration, and inventory.
