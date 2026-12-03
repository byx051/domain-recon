import pytest

from domain_recon import cli


SAMPLE = {
    "domain": "example.com",
    "dns": {"A": ["93.184.215.14"], "AAAA": [], "MX": [], "NS": ["a.iana-servers.net."], "TXT": [], "CAA": []},
    "whois": {"registrar": "iana", "created": "1995-08-14", "updated": "", "expires": "2027-08-13", "status": [], "nameservers": ["a.iana-servers.net"]},
    "subdomains": {"count": 1, "names": ["www.example.com"]},
    "tls": {"issuer": "DigiCert", "expires": "2027-01-15", "days_left": 400, "protocol": "TLSv1.3", "san_count": 2},
    "headers": {"status": 200, "server": "", "powered_by": "", "present": [], "missing": ["x-frame-options"], "score": 0, "grade": "F"},
}


def test_pretty_prints_every_section(capsys):
    cli.pretty(SAMPLE)
    out = capsys.readouterr().out
    for section in ("dns", "whois", "tls", "headers", "subdomains"):
        assert section in out
    assert "www.example.com" in out


def test_pretty_handles_errors(capsys):
    broken = {**SAMPLE, "tls": {"error": "timed out"}, "whois": {"error": "404"}, "headers": {"error": "refused"}}
    cli.pretty(broken)
    assert "timed out" in capsys.readouterr().out


def test_version(capsys, monkeypatch):
    monkeypatch.setattr("sys.argv", ["domain-recon", "--version"])
    with pytest.raises(SystemExit):
        cli.main()
    assert "domain-recon" in capsys.readouterr().out
