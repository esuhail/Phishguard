from phishguard.urls import canonical, host, site


def test_canonical_strips_noise_that_would_leak_the_source():
    # The phishing feed writes "x.com/", the popularity list "x.com": same URL.
    assert canonical("https://x.com/") == canonical("https://x.com") == "https://x.com"
    assert canonical("HTTPS://WWW.Example.COM:443/") == "https://www.example.com"
    assert canonical("http://example.com:80/a#frag") == "http://example.com/a"


def test_canonical_keeps_signals():
    assert canonical("https://paypal.com@203.0.113.7:8080/login") == "https://paypal.com@203.0.113.7:8080/login"
    assert canonical("example.com/a?b=1") == "http://example.com/a?b=1"


def test_idn_hosts_become_punycode_like_browsers():
    assert canonical("https://аpple.com/") == "https://xn--pple-43d.com"


def test_site_treats_hosting_platforms_as_separate_owners():
    assert site("https://evil.pages.dev/login") == "evil.pages.dev"
    assert site("https://docs.python.org/3/") == "python.org"
    assert host("https://A.B.example.co.uk/x") == "a.b.example.co.uk"
