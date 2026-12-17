

def test_name_lookup_failure_retries_over_ipv4(monkeypatch):
    import socket
    import smtplib
    from backend.app import mailer

    calls = []

    def broken(*a, **k):
        calls.append("normal")
        raise socket.gaierror(11004, "getaddrinfo failed")

    class Fake:
        def __init__(self, *a, **k):
            calls.append("ipv4")
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
        def login(self, *a):
            pass
        def send_message(self, msg):
            calls.append("sent")

    monkeypatch.setattr(smtplib, "SMTP_SSL", broken)
    monkeypatch.setattr(mailer, "_SMTPSSL4", Fake)
    mailer._deliver("smtp.example.com", 465, "u", "p", object())
    assert calls == ["normal", "ipv4", "sent"]
