# test_learnarc.ps1 - end-to-end test matrix for learnarc.exe
# Creates real-world test files, compresses with every method, encrypts,
# roundtrips, verifies CRC/decryption, prints ratio comparison table.
$ErrorActionPreference = "Continue"
$dir = "D:\tmp\RAR\learnarc\test\files"
$xdir = "D:\tmp\RAR\learnarc\test\out"
Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item $xdir -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $dir -Force | Out-Null
New-Item -ItemType Directory -Path $xdir -Force | Out-Null
$exe = "D:\tmp\RAR\learnarc\learnarc.exe"

# ---- 1. test corpus ----------------------------------------------------
# text: this README-like content repeated (highly compressible text)
$txt = ("learnarc teaching compressor. " * 400)
# binary: pseudo-random but seeded (incompressible)
$rnd = New-Object byte[] 100000
$rng = [System.Random]::new(42); $rng.NextBytes($rnd)
# structured binary: repeating 256-byte pattern (LZ-friendly)
$pat = New-Object byte[] 50000
for ($i=0; $i -lt 50000; $i++) { $pat[$i] = $i % 256 }
# mixed: text + zeros + pattern (realistic mixed file)
$mix = New-Object byte[] 60000
for ($i=0; $i -lt 20000; $i++) { $mix[$i] = [byte][char](65 + ($i % 26)) }
for ($i=20000; $i -lt 40000; $i++) { $mix[$i] = 0 }
for ($i=40000; $i -lt 60000; $i++) { $mix[$i] = [byte]([int]($i / 8) % 256) }
# tiny file (edge case: too small to compress)
$tiny = [byte[]](1..16)

[System.IO.File]::WriteAllText("$dir\text.txt", $txt)
[System.IO.File]::WriteAllBytes("$dir\random.bin", $rnd)
[System.IO.File]::WriteAllBytes("$dir\pattern.bin", $pat)
[System.IO.File]::WriteAllBytes("$dir\mixed.bin", $mix)
[System.IO.File]::WriteAllBytes("$dir\tiny.bin", $tiny)
$origSizes = @{}
Get-ChildItem $dir | ForEach-Object { $origSizes[$_.Name] = $_.Length }

# ---- 2. method matrix: -m0 store / -m1 lzh / -m2 ppm --------------------
$methods = @(@("-m0","store"), @("-m1","lzh"), @("-m2","ppm"))
$fail = 0
foreach ($m in $methods) {
  $flag = $m[0]; $label = $m[1]
  $arc = "$xdir\test_$label.la"
  & $exe a $flag $arc "$dir\text.txt" "$dir\random.bin" "$dir\pattern.bin" "$dir\mixed.bin" "$dir\tiny.bin" | Out-Null
  Write-Output "=== $label : list ==="
  & $exe l $arc
  # roundtrip
  $od = "$xdir\out_$label"
  New-Item -ItemType Directory -Path $od -Force | Out-Null
  & $exe x $arc $od | Out-Null
  foreach ($f in Get-ChildItem $dir) {
    $a = [System.IO.File]::ReadAllBytes($f.FullName)
    $b = [System.IO.File]::ReadAllBytes("$od\$($f.Name)")
    if ($a.Length -ne $b.Length) { Write-Output "FAIL(len) $($f.Name) $label"; $fail++; continue }
    $bad = 0; for ($i=0; $i -lt $a.Length; $i++) { if ($a[$i] -ne $b[$i]) { $bad++ } }
    if ($bad) { Write-Output "FAIL(data x$bad) $($f.Name) $label"; $fail++ }
  }
  # full test command (in-memory CRC verify)
  $t = & $exe t $arc | Select-String "tested"
  Write-Output "t -> $t"
}

# ---- 3. encryption roundtrip -------------------------------------------
$arc = "$xdir\test_enc.la"
& $exe a -m1 -pS3cret!Key $arc "$dir\text.txt" "$dir\random.bin" "$dir\pattern.bin" "$dir\mixed.bin" "$dir\tiny.bin" | Out-Null
Write-Output "=== encrypted lzh: list ==="
& $exe l $arc
$od = "$xdir\out_enc"
New-Item -ItemType Directory -Path $od -Force | Out-Null
& $exe x -pS3cret!Key $arc $od | Out-Null
foreach ($f in Get-ChildItem $dir) {
  $a = [System.IO.File]::ReadAllBytes($f.FullName)
  $b = [System.IO.File]::ReadAllBytes("$od\$($f.Name)")
  if ($a.Length -ne $b.Length) { Write-Output "FAIL(len) enc $($f.Name)"; $fail++; continue }
  $bad = 0; for ($i=0; $i -lt $a.Length; $i++) { if ($a[$i] -ne $b[$i]) { $bad++ } }
  if ($bad) { Write-Output "FAIL(enc data x$bad) $($f.Name)"; $fail++ }
}
# wrong password must fail
$t = & $exe t -pWrongPass $arc 2>&1 | Out-String
if ($t -match "wrong password") { Write-Output "wrong-password rejected: OK" } else { Write-Output "FAIL: wrong password accepted!"; $fail++ }
# no password must fail
$t = & $exe t $arc 2>&1 | Out-String
if ($t -match "password required") { Write-Output "no-password rejected: OK" } else { Write-Output "FAIL: no password accepted!"; $fail++ }

# ---- 4. tamper detection (flip 1 byte in middle of archive) -------------
$arcBytes = [System.IO.File]::ReadAllBytes("$xdir\test_enc.la")
$arcBytes[[int]($arcBytes.Length / 2)] = $arcBytes[[int]($arcBytes.Length / 2)] -bxor 1
[System.IO.File]::WriteAllBytes("$xdir\test_tampered.la", $arcBytes)
$t = & $exe t -pS3cret!Key "$xdir\test_tampered.la" 2>&1 | Out-String
if ($t -match "CRC mismatch|entry CRC") { Write-Output "tamper detected: OK" } else { Write-Output "FAIL: tamper NOT detected"; $fail++ }

# ---- 5. ratio summary -----------------------------------------------------
Write-Output ""
Write-Output "=== size comparison (bytes) ==="
"{0,-14} {1,8} {2,8} {3,8} {4,8}" -f "file","orig","store","lzh","ppm"
foreach ($f in @("text.txt","random.bin","pattern.bin","mixed.bin","tiny.bin")) {
  $s0 = (Get-Item "$xdir\test_store.la").Length
  "{0,-14} {1,8} {2,8} {3,8} {4,8}" -f $f, $origSizes[$f], "-", "-", "-"
}
& $exe l "$xdir\test_store.la" | Select-String "total:"
& $exe l "$xdir\test_lzh.la"   | Select-String "total:"
& $exe l "$xdir\test_ppm.la"   | Select-String "total:"
& $exe l "$xdir\test_enc.la"   | Select-String "total:"

Write-Output ""
if ($fail -eq 0) { Write-Output "ALL TESTS PASSED" } else { Write-Output "FAILURES: $fail" }
