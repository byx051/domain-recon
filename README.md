# domain-recon

passive recon for a domain in one command. no api keys, no dependencies, just python 3.9+.

```
$ python recon.py example.com

domain-recon > example.com

dns
  A              93.184.215.14
  NS             a.iana-servers.net
  ...

whois
  registrar      RESERVED-Internet Assigned Numbers Authority
  created        1995-08-14
  ...

tls
  issuer         DigiCert Inc
  expires        2027-01-15 (408d)
  protocol       TLSv1.3

headers
  grade          C (45/100)
  missing        content-security-policy, permissions-policy, ...

subdomains
  found          12
```

## what it checks

| module | source |
|---|---|
| dns | A, AAAA, MX, NS, TXT, CAA over cloudflare dns-over-https |
| whois | rdap.org (the modern replacement for whois) |
| subdomains | certificate transparency logs via crt.sh |
| tls | live handshake: issuer, expiry, protocol |
| headers | security header audit with a simple 0-100 grade |

all five run in parallel, so a full scan usually takes a few seconds.

## usage

```bash
python recon.py example.com
python recon.py example.com --json > report.json
python recon.py example.com --limit 100
```

## notes

everything here is passive and uses public data. only point it at domains you own or have permission to look at.
