import assert from 'node:assert/strict';
import test from 'node:test';
import { sandboxEngine } from './sandboxEngine.ts';

const cases = [
  ['skills.txt', 'Skills: PowerShell, Python, SQL', 'Plaintext / Structured Document'],
  ['report.txt', 'References to Invoke-Expression and FromBase64String', 'Plaintext / Structured Document'],
  ['guide.html', '<html>PowerShell reference</html>', 'HTML Document / Web Lure'],
  ['hello.PS1', 'Write-Output "hello"', 'PowerShell Script'],
  ['hello.txt', '#!/usr/bin/env pwsh\nWrite-Output "hello"', 'PowerShell Script'],
  ['command.txt', 'powershell.exe -Command Get-Date', 'PowerShell Script'],
];

for (const [filename, content, expected] of cases) {
  test('sandbox file type for ' + filename, async () => {
    await sandboxEngine.ensureReady();
    const { sample } = sandboxEngine.uploadSample({
      filename, buffer: Buffer.from(content), uploadedBy: 'test',
    });
    assert.equal(sample.magicType, expected);
  });
}
