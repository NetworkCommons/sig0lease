<h1 align="center">
  sig0lease</br>
  <sub></sub>
</h1>

<p align="center">
  to name is to own
</p>

<br><br>

<h4 align="center">
  <a href="#-prepare">📝 Prepare</a>
  <span> • </span>
  <a href="#-install">💾 Install</a>
  <span> • </span>
  <a href="#-quick-start">🎮 Quick start</a>
  <span> • </span>
  <a href="#-links">🌐 Links</a>
  <span> • </span>
  <a href="#-contributing">👤 Contributing</a>
  <span> • </span>
  <a href="#-license">💼 License</a>
</h4>


sig0lease is an implementation of DNS leases (as described in RFC 9664) together with an implementation of the Service Registration Protocol (described in RFC 9665) a sig0lease proxy server handles lease management for DNS updates on behalf of authoritative DNS resolvers for lease registrations and renewals by sig0lease clients. The concept of a DNS lease can be thought of as similar to a DHCP lease except it is a lease for DNS names rather than for IP addresses). 

Similar to sig0namectl, a SIG(0) KEY Resource Record (RR) is used as a secure DNS update method. A client may apply for registration of a DNS KEY lease that may be periodically refreshed. If the agreed lease time expires without renewal, the KEY RR and all other RRs leased through it are removed from the DNS zone. If the lease is renewed within the lease expiration time, then the leases are refreshed. While the KEY is active within the zone, DNS update rights are granted on a first come, first served (FCFS) basis.


<details id="toc">
 <summary><strong>🚩 Table of Contents</strong> (click to expand)</summary>

* [Prepare](#-prepare)
* [Install](#-install)
* [Logging](#-logging)
* [Quick start](#-quick-start)
* [Links](#-links)
* [Contributing](#-contributing)
* [License](#-license)
</details>

##  📝 Prepare

[TODO]


## ⛭ Build

To build the golang proxy server `sig0lease` into `bin/<os>/` (`<os>` is `linux` or `darwin`),

```
make build
```

To build the clients `sig0lease-client` (RFC 9664), `sig0lease-srp-client` (RFC 9665) and `sig0lease-agent` into the same directory,
```
make build-client
```

## 💾 Install

For the container image, see [docs/container.md](docs/container.md).

## 📜 Logging

The proxy logs to stdout by default. Two environment variables change that:

| Variable | Values | Default |
|---|---|---|
| `DEBUG_LEVEL` | `debug`, `info`, `warn`, `error` | `info` |
| `LOG_OUTPUT` | `stdout`, `syslog`, `both` | `stdout` |

With `syslog` or `both`, each line also goes to the local system log, tagged `sig0lease` with facility `daemon`, at the severity matching its level:

* Linux: `journalctl -t sig0lease`, or `/var/log/syslog`. Under systemd, stdout already reaches the journal, so use `syslog` rather than `both` to avoid duplicate lines.
* macOS: Console.app (Action → Include Info Messages), or `log show --info --predicate 'process == "sig0lease"'`. Syslog on macOS needs a server built with cgo, which can only target macOS from a Mac: `make build` on a Mac gives one. For the same reason `make release`, which builds every platform, runs on macOS only.

The proxy refuses to start if the system log can't be used, including on Windows, which has none.

Every change the proxy makes in DNS is logged at `info`, one line per record, for example:

```
DNS update applied: zone=zenr.io. server=ns1.free2air.org:53 added test.dev.zenr.io. 10 IN TXT "hello"
```

## 🎮 Quick start

To see it working, a laptop publishing its site, services and a name on the live `zenr.io`
zone, follow [docs/demo.md](docs/demo.md); `demo/run.sh` runs D1, and D2 on a Mac, in one terminal.

### Lease Registration of a named KEY Resource Record

```mermaid
sequenceDiagram
autonumber
  participant R as Requester<br><br>(sig0lease client)
  participant P as Provider<br><br>(sig0lease proxy server)
  participant D as DNS<br><br>(Authoritative DNS server)

  R->>R: Generate named keypair
  R->>P: Request lease registration of named public key
  P->>P: Apply registration policy
  break when named public key fails policy
    P->>R: Show unsuccessful registration
  end
  P->>+D: Lease Registration DNS KEY RR Update
  break when DNS RR UPDATE fails
    D->>P: Indicate unsuccessful DNS KEY RR Update
    P->>R: Indicate unsuccessful named key registration request
  end
  D->>P: Indicate successful DNS KEY RR Update
  P->>R: Show successful named key registration request
  break when no successful KEY RR lease refresh occurs within the Lease Duration 
    P-->>D: Lease Registration DNS KEY RR deletion 
  end
```

By default, DNS KEY labels beneath a compatible domain zone can be claimed on a "First Come, First Served" (FCFS) basis.

The successful registration can be verified by

`dig mysubdomain.zenr.io KEY`

returning the listed public key for the specific FQDN.

Note: It may take a minute or so for your local DNS resolver to update its cache with the new key.

### Lease Refresh of a named KEY Resource Record

```mermaid
sequenceDiagram
autonumber
  participant R as Requester<br><br> (sig0lease client)
  participant P as Provider<br><br>(sig0lease proxy server)
  participant D as DNS<br><br>(Authoritative DNS server)
  R->>R: Create KEY resource record lease refresh request & sign with named private key
  R->>P: Request refresh of DNS KEY RR lease
  P->>P: Verify refresh request signature against registered leased named key
  break when update request signature does not match registered named public key
    P-->>R: Show unsuccessful lease refresh
  end
  P->>P: update lease timeout counters for refreshed KEY RR lease
  P->>R: Show successful lease refresh

```

***
**[🔝 back to top](#toc)**


## 😍 Acknowledgements

Copyright (C) 2026 Burns, Jud, Bocconi GbR (Adam Burns, Mathias Jud, Stefano Bocconi)

The key loading in `pkg/keyrec` is adapted from [sig0namectl](https://github.com/NetworkCommons/sig0namectl): Copyleft (ɔ) 2022 Adam Burns, [free2air limited](https://free2air.net) & the [Dyne.org](https://www.dyne.org) foundation, Amsterdam

sig0lease was developed from June to November 2026 with funding from the German Federal Ministry of Research, Technology and Space (BMFTR) through Class 02 of the [Prototype Fund](https://prototypefund.de).

<p>
  <img src="docs/images/BMFTR_en_Web_RGB_gef_durch.png" alt="With funding from the Federal Ministry of Research, Technology and Space" height="150">
  <img src="docs/images/Prototype_Fund_Banner_Hell_EN.png" alt="Supported by the Prototype Fund" height="150">
</p>

**[🔝 back to top](#toc)**

***
## 🌐 Links


**[🔝 back to top](#toc)**

***
## 👤 Contributing

1.  🔀 [FORK IT](../../fork)
2.  Create your feature branch `git checkout -b feature/branch`
3.  Commit your changes `git commit -am 'Add some fooBar'`
4.  Push to the branch `git push origin feature/branch`
5.  Create a new Pull Request
6.  🙏 Thank you


**[🔝 back to top](#toc)**

***
## 💼 License
    sig0lease - sustainable dynamic DNS Service Discovery
    Copyright (C) 2026 Burns, Jud, Bocconi GbR (Adam Burns, Mathias Jud, Stefano Bocconi)

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU Affero General Public License as
    published by the Free Software Foundation, either version 3 of the
    License, or (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU Affero General Public License for more details.

    You should have received a copy of the GNU Affero General Public License
    along with this program.  If not, see <http://www.gnu.org/licenses/>.

**[🔝 back to top](#toc)**
