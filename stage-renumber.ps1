$ErrorActionPreference = 'Stop'
$enc = [System.Text.Encoding]::GetEncoding(28591)
function IndexLines($path) {
  $tmp = [System.IO.Path]::GetTempFileName()
  cmd /c "git show :$path > `"$tmp`"" | Out-Null
  $bytes = [System.IO.File]::ReadAllBytes($tmp)
  Remove-Item $tmp -Force
  return $enc.GetString($bytes) -split "`n"
}
function WorkLines($path) { return $enc.GetString([System.IO.File]::ReadAllBytes($path)) -split "`n" }
$refs = @{
  'CLIENT/src/Vaultee/Services/AppController.cs' = @(94,191,209,265,278,284,287,290,326,329,394,423,435,441,483,492,497,542,602,698,722,769,1100,817,845,892,893,927,1076,1127,1248,1296,1455,1478,1502,1566,1706,1800,1803,1986,1993,2014,2063,115,117,1264,1395,641,623,1461)
  'CLIENT/src/Vaultee/Forms/MainForm.cs' = @(154,340,417,521,557,563,580,589,645,705,779,786,840,843,848,964,996,1062,1286,1380,1394,91,246,894,184)
  'CLIENT/src/Vaultee/Program.cs' = @(85,96)
  'CLIENT/src/Vaultee.Core/Storage/LocalVaultStore.cs' = @(133,162,185,192,218,264,366,416,43,335)
}
foreach ($path in $refs.Keys) {
  $wl = WorkLines $path
  $il = IndexLines $path
  foreach ($n in ($refs[$path] | Sort-Object -Unique)) {
    $want = $wl[$n - 1].Trim()
    $hits = @()
    for ($i = 0; $i -lt $il.Count; $i++) { if ($il[$i].Trim() -eq $want) { $hits += ($i + 1) } }
    $short = $want
    if ($short.Length -gt 60) { $short = $short.Substring(0, 60) }
    if ($hits.Count -eq 1) { Write-Output "$path [$n -> $($hits[0])] $short" }
    else { Write-Output "$path [$n -> AMBIGUOUS: $($hits -join ',')] $short" }
  }
}
