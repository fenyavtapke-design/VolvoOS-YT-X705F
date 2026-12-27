param(
  [string]$Adb = 'adb',
  [switch]$SelfTest
)
$ErrorActionPreference = 'Stop'
# Fixed allow-list: no full getprop, dumpsys, logs, serial, MAC, IMEI or user files.
function Classify([string]$Model) {
  switch ($Model) {
    'Lenovo YT-X705F' { 'TARGET_X705F_REVIEW_REQUIRED'; break }
    'YT-X705F' { 'TARGET_X705F_REVIEW_REQUIRED'; break }
    'Lenovo YT-X705L' { 'CANDIDATE_X705L_DO_NOT_FLASH'; break }
    'YT-X705L' { 'CANDIDATE_X705L_DO_NOT_FLASH'; break }
    'Lenovo YT-X705X' { 'CANDIDATE_X705X_DO_NOT_FLASH'; break }
    'YT-X705X' { 'CANDIDATE_X705X_DO_NOT_FLASH'; break }
    default { 'UNSUPPORTED_OR_UNKNOWN_DO_NOT_FLASH' }
  }
}
$Properties = @(
 'ro.product.vendor.device','ro.product.vendor.model','ro.product.device','ro.product.model',
 'ro.product.board','ro.board.platform','ro.hardware','ro.product.cpu.abilist',
 'ro.build.version.release','ro.build.version.sdk','ro.build.version.security_patch',
 'ro.vendor.build.fingerprint','ro.vendor.build.version.release','ro.vendor.build.version.security_patch',
 'ro.vndk.version','ro.treble.enabled','ro.boot.slot_suffix','ro.build.ab_update',
 'ro.boot.flash.locked','ro.boot.verifiedbootstate','ro.boot.vbmeta.device_state'
)
if ($SelfTest) {
  if ((Classify 'YT-X705F') -ne 'TARGET_X705F_REVIEW_REQUIRED' -or
      (Classify 'YT-X705L') -ne 'CANDIDATE_X705L_DO_NOT_FLASH' -or
      (Classify 'YT-X705X') -ne 'CANDIDATE_X705X_DO_NOT_FLASH' -or
      (Classify 'YT-X703F') -ne 'UNSUPPORTED_OR_UNKNOWN_DO_NOT_FLASH') { throw 'Model self-test failed' }
  if ($Properties -match '(?i)serial|imei|mac|account|location') { throw 'Unsafe property list' }
  'SELFTEST_OK: model policy and property allow-list.'
  exit 0
}
$null = Get-Command $Adb -ErrorAction Stop
$lines = & $Adb devices 2>$null
if ($LASTEXITCODE -ne 0) { throw 'adb devices failed' }
$active = @($lines | Where-Object { $_ -match '^\S+\s+device\s*$' })
if ($active.Count -ne 1) { throw 'Connect exactly one authorized Android device; no report produced.' }
$serial = ($active[0] -split '\s+')[0]  # used locally only; never output or save
function Query([string[]]$Command) {
  $result = & $Adb -s $serial shell @Command 2>$null
  if ($LASTEXITCODE -ne 0) { return 'unavailable' }
  $value = (($result -join ' ').Trim())
  if (!$value) { return 'unavailable' }
  return $value
}
$details = [Collections.Generic.List[string]]::new()
$details.Add('VolvoOS preflight v0.1 | READ ONLY | NOT FLASH AUTHORIZATION')
$values=@{}
foreach ($key in $Properties) {
  $v=Query @('getprop',$key)
  # Firmware values should be short printable identifiers, not arbitrary terminal content.
  if ($v.Length -gt 256 -or $v -notmatch '^[A-Za-z0-9._:/ ,+()\-]+$') {$v='unavailable'}
  $values[$key]=$v
  $details.Add("$key=$v")
}
$model=$values['ro.product.vendor.model']
if ($model -eq 'unavailable') {$model=$values['ro.product.model']}
$details.Add("compatibility=$(Classify $model)")
$kernel=Query @('uname','-r')
if ($kernel -notmatch '^[A-Za-z0-9._+\-]+$') {$kernel='unavailable'}
$details.Add("kernel_release=$kernel")
# Read only filenames and file hashes, never contents or arbitrary partitions.
$power=Query @('ls','/sys/class/power_supply')
if ($power -notmatch '^[A-Za-z0-9_\- ]+$') {$power='unavailable'}
$details.Add("power_supply_names=$power")
foreach($cfg in @(
 '/vendor/etc/mixer_paths_sdm439_pm8953.xml',
 '/vendor/etc/mixer_paths_mtp.xml',
 '/vendor/etc/audio_policy_configuration.xml',
 '/vendor/etc/audio_platform_info.xml',
 '/vendor/etc/audio/audio_policy_configuration.xml'
)) {
  $v=Query @('sha256sum',$cfg)
  if($v -match '^([a-fA-F0-9]{64})\s'){ $details.Add("sha256 $cfg=$($Matches[1].ToLowerInvariant())") }
  else { $details.Add("sha256 $cfg=unavailable") }
}
$details.Add('Review this report before sharing. No upload is performed.')
$out=Join-Path $PWD 'VolvoOS-preflight.txt'
if(Test-Path -LiteralPath $out){throw 'VolvoOS-preflight.txt already exists. Move it first to avoid overwrite.'}
[IO.File]::WriteAllLines($out,$details,[Text.UTF8Encoding]::new($false))
'Saved VolvoOS-preflight.txt. Review before sharing.'
