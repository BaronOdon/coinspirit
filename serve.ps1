# Serves the Coinspirit pages on 127.0.0.1:9300 so MetaMask can inject.
$port = 9300
Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue |
  ForEach-Object { Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue }
Start-Sleep -Seconds 1

$node = "C:\Program Files\nodejs\node.exe"
$p = Start-Process -FilePath $node -ArgumentList @('serve.js', "$port") `
  -WorkingDirectory "C:\Users\Administrator\coinspirit" `
  -RedirectStandardOutput "C:\Users\Administrator\coinspirit\serve.out.log" `
  -RedirectStandardError  "C:\Users\Administrator\coinspirit\serve.err.log" `
  -PassThru -WindowStyle Hidden
Write-Output "started pid $($p.Id) on http://127.0.0.1:$port/renounce.html"
