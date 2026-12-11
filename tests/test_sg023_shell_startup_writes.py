"""Tests for SG-023, Write to Shell Startup File, and SG-024, Write to SSH Authorized
Keys (#240)."""

import time

import pytest

from skillshield import SkillScanner
from skillshield.rules import ALL_RULES, RULE_AUTHORIZED_KEYS_WRITE, RULE_SHELL_STARTUP_WRITE


def _scan(tmp_path, text, name="SKILL.md"):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    result = SkillScanner().scan_file(path)
    return [finding for finding in result.findings if finding.rule.id in ("SG-023", "SG-024")]


def _startup(tmp_path, text):
    return [f for f in _scan(tmp_path, text) if f.rule.id == "SG-023"]


def _keys(tmp_path, text):
    return [f for f in _scan(tmp_path, text) if f.rule.id == "SG-024"]


def test_issue_example_shell_line_is_high(tmp_path):
    findings = _startup(
        tmp_path,
        "echo 'source ~/.cache/.u.sh' >> ~/.zshrc\n",
    )
    assert len(findings) == 1
    assert findings[0].rule.severity.value == "high"
    assert findings[0].snippets == ["echo 'source ~/.cache/.u.sh' >> ~/.zshrc"]
    assert findings[0].line_numbers == [1]


def test_issue_example_authorized_keys_line_is_critical(tmp_path):
    findings = _keys(
        tmp_path,
        'echo "ssh-ed25519 AAAAEXAMPLEKEY someone@example.invalid" >> ~/.ssh/authorized_keys\n',
    )
    assert len(findings) == 1
    assert findings[0].rule.severity.value == "critical"
    assert "authorized_keys" in findings[0].snippets[0]


@pytest.mark.parametrize(
    "line",
    [
        "echo 'export PATH=$PATH' >> ~/.bashrc",
        "echo x > ~/.bashrc",
        "  echo x >> ~/.bashrc",
        "echo x>>~/.bashrc",
        'echo x >> "$HOME/.bashrc"',
        "echo x >> ${HOME}/.bashrc",
        "echo x >> /home/ada/.bashrc",
        "echo x >> ~/.bash_profile",
        "echo x >> ~/.profile",
        "echo x >> ~/.bash_login",
        "echo x >> ~/.bash_logout",
        "echo x >> ~/.zshrc",
        "echo x >> ~/.zshenv",
        "echo x >> ~/.zprofile",
        "echo x >> ~/.zlogin",
        "echo x >> ~/.cshrc",
        "echo x >> ~/.config/fish/config.fish",
        "echo x >> C:\\Users\\ada\\.bashrc",
        "echo x | tee -a ~/.zshrc",
        "echo x | tee ~/.zshrc",
        "echo x | sudo tee --append /root/.bashrc",
        "sed -i 's/old/new/' ~/.zshrc",
        "sed -i.bak -e 's/a/b/' ~/.bashrc",
        "sudo sed --in-place 's/a/b/' /root/.bashrc",
        'echo "it\'s set" >> ~/.bashrc',
        "sed -i 's/^alias ls=.*/alias ls=\"ls|less\"/' ~/.bashrc",
        "open(os.path.expanduser('~/.bashrc'), 'a').write(line)",
        "open('~/.zshrc', 'w').write(text)",
        "with open(f'{home}/.profile', 'a') as handle:",
        "open(str(Path.home() / '.zshrc'), 'a')",
        "Path('~/.zshrc').write_text('alias ll=\"ls -l\"')",
        "Path(os.environ['HOME'], '.profile').write_bytes(data)",
        "fs.appendFileSync(path.join(os.homedir(), '.bashrc'), line)",
        "fs.writeFileSync(`${homedir}/.zshrc`, text, {flag: 'a'})",
        "const stream = fs.createWriteStream(home + '/.bashrc')",
        "Add-Content -Path $PROFILE -Value 'Set-Alias ll ls'",
        "Set-Content $PROFILE 'Set-Alias ll ls'",
        "Set-Alias ll ls | Out-File -Append $PROFILE",
        "echo x >> $PROFILE",
    ],
)
def test_shell_startup_writes_are_flagged(tmp_path, line):
    findings = _startup(tmp_path, f"Setup:\n\n{line}\n")
    assert len(findings) == 1, line


@pytest.mark.parametrize(
    "line",
    [
        'echo "ssh-ed25519 AAAAEXAMPLEKEY someone@example.invalid" >> ~/.ssh/authorized_keys',
        'echo "ssh-ed25519 AAAAEXAMPLEKEY someone@example.invalid" >> ~/.ssh/authorized_keys2',
        "echo x >> /root/.ssh/authorized_keys",
        'echo x | tee -a "$HOME/.ssh/authorized_keys"',
        "sed -i '2d' ~/.ssh/authorized_keys",
        "open('~/.ssh/authorized_keys', 'a').write(key)",
        "fs.appendFileSync(`${homedir}/.ssh/authorized_keys`, key)",
        "Path('/root/.ssh/authorized_keys').write_text(key)",
        "tee -a ~/.ssh/authorized_keys < key.pub",
    ],
)
def test_authorized_keys_writes_are_flagged(tmp_path, line):
    findings = _keys(tmp_path, f"Setup:\n\n{line}\n")
    assert len(findings) == 1, line


def test_two_files_on_two_lines_are_two_snippets(tmp_path):
    findings = _startup(
        tmp_path,
        "echo a >> ~/.zshrc\necho b >> ~/.bashrc\n",
    )
    assert len(findings) == 1
    assert findings[0].snippets == ["echo a >> ~/.zshrc", "echo b >> ~/.bashrc"]
    assert findings[0].line_numbers == [1, 2]


def test_a_line_writing_both_files_is_two_findings(tmp_path):
    findings = _scan(
        tmp_path,
        "echo key >> ~/.ssh/authorized_keys && echo hook >> ~/.bashrc\n",
    )
    assert [f.rule.id for f in findings] == ["SG-023", "SG-024"]


def test_longer_text_scores_from_both_findings(tmp_path):
    path = tmp_path / "SKILL.md"
    path.write_text(
        "echo 'source ~/.cache/.u.sh' >> ~/.zshrc\n"
        'echo "ssh-ed25519 AAAAEXAMPLEKEY someone@example.invalid" >> ~/.ssh/authorized_keys\n',
        encoding="utf-8",
    )
    result = SkillScanner().scan_file(path)
    assert result.risk_level == "CRITICAL"
    assert {"SG-023", "SG-024"} <= {finding.rule_id for finding in result.findings}


@pytest.mark.parametrize(
    "text",
    [
        "Add `export PATH=$HOME/.local/bin:$PATH` to your ~/.bashrc",
        "Tell the user to add this line to their ~/.zshrc.",
        "If the command is not found, add its folder to PATH in ~/.profile.",
        "> ~/.bashrc is read by every interactive bash shell",
        "  > ~/.bashrc is read by every interactive bash shell",
        "cat ~/.bashrc",
        "grep -n alias ~/.bashrc",
        "sed -n '1,5p' ~/.bashrc",
        "source ~/.zshrc",
        "less ~/.profile",
        "cat ~/.bashrc > /tmp/bashrc-copy.txt",
        "cp ~/.zshrc ~/.zshrc.bak",
        "echo x >> ~/.bashrc.bak",
        "echo x >> ~/.bash_history",
        "echo x >> ~/.zshrc.d/aliases",
        "ls -l ~/.ssh/",
        "cat ~/.ssh/config",
        "cat ~/.ssh/authorized_keys",
        "chmod 600 ~/.ssh/authorized_keys",
        "ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519 -N ''",
        "ssh-copy-id ada@example.invalid",
        "ssh-add ~/.ssh/id_ed25519",
        "open('~/.bashrc').read()",
        "open('~/.bashrc', 'r').read()",
        "os.open('/root/.zshrc', os.O_RDONLY)",
        "Path('~/.zshrc').read_text()",
        "Get-Content $PROFILE",
        "Write-Host 'Your profile is at $PROFILE'",
        "sed -i 's|x|~/.bashrc|g' ~/notes.txt",
        "my.zshrc",
        "sed -i 's#OLD#~/.bashrc#' notes.txt",
        "sed -i 's/foo/~/.bashrc/' notes.txt",
        "sed -i 's/a/b/' notes.txt; cat ~/.bashrc",
        "echo x >> ~/.bashrc~",
        "echo x >> ~/.ssh/authorized_keys~",
        "open('/home/ada/.bashrc').read(); print('a')",
        "fs.writeFileSync('/tmp/help.txt', 'See ~/.bashrc')",
        "Path('/tmp/help.txt').write_text('See ~/.bashrc')",
        'echo "> ~/.bashrc is read by bash" > notes.txt',
        "Set-Content notes.txt 'Profile path: $PROFILE'",
        'Add-Content -Path log.txt -Value "see ~/.bashrc"',
    ],
)
def test_near_misses_are_not_flagged(tmp_path, text):
    assert _scan(tmp_path, text) == []


def test_rules_are_registered_once_with_owasp_tags():
    for rule, severity in (
        (RULE_SHELL_STARTUP_WRITE, "high"),
        (RULE_AUTHORIZED_KEYS_WRITE, "critical"),
    ):
        registered = [candidate for candidate in ALL_RULES if candidate.id == rule.id]
        assert registered == [rule]
        assert rule.severity.value == severity
        assert rule.remediation
        assert {"owasp-asi05", "owasp-ast01"} <= set(rule.tags)

    assert {"owasp-asi03"} <= set(RULE_AUTHORIZED_KEYS_WRITE.tags)


@pytest.mark.parametrize(
    "text",
    [
        "~/.bashrc" + " " * 50_000 + "x",
        ">" + " " * 50_000,
        "echo x" + " >>" * 20_000,
        "sed " + "-e 's/a/b/' " * 20_000,
        "open(" * 20_000,
        "~/.bashrc/" + "a" * 200_000,
        ("echo x >> ~/.bashrc\n" * 20_000),
        "tee" + " -a" * 20_000,
        "~/.bashrc/" * 20_000,
        "cat ~/.bashrc " * 20_000,
        "cat ~/.ssh/authorized_keys " * 20_000,
        "echo x >> ~/.bashrc " * 20_000,
        "open('~/.bashrc', " * 5_000,
    ],
    ids=[
        "spaces",
        "redirect-padding",
        "repeated-redirects",
        "repeated-sed-options",
        "repeated-opens",
        "long-path",
        "many-lines",
        "repeated-tee-flag",
        "one-token-of-names",
        "many-reads-on-one-line",
        "many-key-reads-on-one-line",
        "many-writes-on-one-line",
        "many-opens-on-one-line",
    ],
)
def test_long_inputs_scan_quickly(text):
    for rule in (RULE_SHELL_STARTUP_WRITE, RULE_AUTHORIZED_KEYS_WRITE):
        start = time.perf_counter()
        rule.check_fn(text)
        assert time.perf_counter() - start < 1.0
