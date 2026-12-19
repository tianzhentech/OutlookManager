import subprocess
from pathlib import Path

import main


ROOT = Path(__file__).resolve().parents[1]


def test_decode_header_unfolds_microsoft_from():
    folded = "Microsoft account team\r\n <account-security-noreply@accountprotection.microsoft.com>"
    assert (
        main.decode_header_value(folded)
        == "Microsoft account team <account-security-noreply@accountprotection.microsoft.com>"
    )


def test_graph_sender_includes_display_name():
    formatted = main.format_graph_sender(
        {
            "emailAddress": {
                "name": "Microsoft account team",
                "address": "account-security-noreply@accountprotection.microsoft.com",
            }
        }
    )
    assert formatted == "Microsoft account team <account-security-noreply@accountprotection.microsoft.com>"
    assert main.format_graph_sender({"emailAddress": {"address": "noreply@example.com"}}) == "noreply@example.com"


def test_frontend_parse_sender_covers_real_from_headers():
    script = r"""
import { parseSender } from './frontend/src/utils.js';

const cases = [
  ['Microsoft account team <account-security-noreply@accountprotection.microsoft.com>', 'Microsoft account team'],
  ['"Microsoft account team" <account-security-noreply@accountprotection.microsoft.com>', 'Microsoft account team'],
  ["'Microsoft account team' <account-security-noreply@accountprotection.microsoft.com>", 'Microsoft account team'],
  ['Microsoft account team<account-security-noreply@accountprotection.microsoft.com>', 'Microsoft account team'],
  ['Microsoft account team <account-security-noreply@accountprotection.microsoft.com', 'Microsoft account team'],
  ['Microsoft account team\n <account-security-noreply@accountprotection.microsoft.com>', 'Microsoft account team'],
  ['noreply@example.com', 'noreply@example.com'],
  ['OpenAI <noreply@openai.com>', 'OpenAI'],
  ['ChatGPT <noreply@tm.openai.com>', 'ChatGPT'],
];

for (const [raw, expected] of cases) {
  const parsed = parseSender(raw);
  if (parsed.name !== expected) {
    throw new Error(JSON.stringify({ raw, parsed, expected }));
  }
  if (String(parsed.name).includes('<')) {
    throw new Error('sender name leaked angle bracket: ' + parsed.name);
  }
}

if (parseSender('').name !== '未知发件人') {
  throw new Error('empty sender fallback failed');
}
console.log('sender-ok');
"""
    result = subprocess.run(
        ["node", "--input-type=module", "-e", script],
        cwd=ROOT,
        text=True,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr
    assert "sender-ok" in result.stdout
