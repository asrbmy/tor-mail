from pathlib import Path

WF = Path(__file__).resolve().parent.parent / ".github" / "workflows"


def test_workflows_are_least_privilege():
    files = list(WF.glob("*.yml"))
    assert files
    for f in files:
        text = f.read_text()
        assert "pull_request_target" not in text, "runs untrusted code with secrets"
        assert "permissions:\n  contents: read" in text
        assert "secrets." not in text
        assert "persist-credentials: false" in text
        assert "${{ github.event" not in text, "event data in a shell step allows script injection"
