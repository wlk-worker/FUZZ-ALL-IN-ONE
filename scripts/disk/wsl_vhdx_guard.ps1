<#
.SYNOPSIS
    WSL2 ext4.vhdx 磁盘守卫：状态 / 压缩 / 熔断。

.DESCRIPTION
    解决三件事：
      1) 删除不回收 -- guest 内 rm 之后必须 compact 才能还给 Windows；
      2) vhdx 只增不减 -- 定期 diskpart compact（本机已验证可行，见 compact_result.log）；
      3) 宿主写满导致 guest EIO -- 用宿主侧看门狗提前熔断，而不是等 getpwuid 报错。

    注意：
      * 不要启用 [experimental] sparseVhd=true -- 稀疏 vhdx 无法被 Optimize-VHD 压缩，且有损坏报告。
      * vhdx 所在目录不得开 NTFS 压缩 / CompactOS / OneDrive 同步。
      * -Compact 需要管理员 + WSL 完全停掉（脚本会自动 wsl --terminate）。

.EXAMPLE
    .\wsl_vhdx_guard.ps1 -Status
    .\wsl_vhdx_guard.ps1 -Compact
    .\wsl_vhdx_guard.ps1 -Compact -Distro Ubuntu
    .\wsl_vhdx_guard.ps1 -Watch -MinFreeGb 40      # 建议做成 5 分钟计划任务
#>
[CmdletBinding(DefaultParameterSetName = 'Status')]
param(
    [Parameter(ParameterSetName = 'Status')]  [switch]$Status,
    [Parameter(ParameterSetName = 'Compact')] [switch]$Compact,
    [Parameter(ParameterSetName = 'Watch')]   [switch]$Watch,
    [string]$Distro,
    [string]$Vol = 'D:',
    [int]$MinFreeGb = 40,
    [int]$IntervalSec = 300,
    [string]$LogPath = (Join-Path $env:TEMP 'wsl_vhdx_guard.log')
)

$ErrorActionPreference = 'Continue'

function Clean([string]$s) {
    if ($null -eq $s) { return '' }
    return ($s -replace "`0", '')
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $pr = New-Object Security.Principal.WindowsPrincipal($id)
    return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Log([string]$msg) {
    $line = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + '  ' + $msg
    Write-Host $line
    Add-Content -Path $LogPath -Value $line -Encoding utf8 -ErrorAction SilentlyContinue
}

function Get-WslDistros {
    $root = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss'
    $out = @()
    foreach ($k in (Get-ChildItem $root -ErrorAction SilentlyContinue)) {
        $p = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue
        if ($null -eq $p) { continue }
        $bp = $p.BasePath
        if ([string]::IsNullOrWhiteSpace($bp)) { continue }
        # 注意：docker-desktop 的 BasePath 形如 \\?\C:\...，Join-Path 会报 "drive is null"，只能用字符串拼接
        $vhdx = $bp.TrimEnd('\') + '\ext4.vhdx'
        $managed = $p.DistributionName -like 'docker-*'
        $out += [pscustomobject]@{
            Name     = $p.DistributionName
            Version  = $p.Version
            BasePath = $bp
            Vhdx     = $vhdx
            Exists   = (Test-Path -LiteralPath $vhdx)
            Managed  = $managed
        }
    }
    return $out
}

function Get-GuestUsedGb([string]$name) {
    $raw = & wsl.exe -d $name -u root -- df -B1 / 2>$null
    $txt = Clean ($raw -join "`n")
    $line = ($txt -split "`n" | Where-Object { $_ -match '^\S+\s+\d+' } | Select-Object -Last 1)
    if (-not $line) { return $null }
    $f = $line.Trim() -split '\s+'
    if ($f.Count -lt 3) { return $null }
    return [math]::Round(([double]$f[2]) / 1GB, 2)
}

function Get-VolFreeGb {
    $d = Get-CimInstance Win32_LogicalDisk -Filter ("DeviceID='" + $Vol + "'") -ErrorAction SilentlyContinue
    if ($d) { return [math]::Round($d.FreeSpace / 1GB, 2) }
    return $null
}

function Show-Status {
    $free = Get-VolFreeGb
    Write-Host ''
    Write-Host ('=== 宿主 ' + $Vol + ' ===  free = ' + $free + ' GiB') -ForegroundColor Cyan

    $rows = @()
    foreach ($d in (Get-WslDistros)) {
        if (-not $d.Exists) { continue }
        $sz = [math]::Round((Get-Item -LiteralPath $d.Vhdx).Length / 1GB, 2)
        $used = $null
        # Docker 托管的发行版不查 guest（查一次会把它启起来），用 compact_docker_vhdx.ps1 单独处理
        if ($d.Version -eq 2 -and -not $d.Managed) { $used = Get-GuestUsedGb $d.Name }
        $ratio = $null
        if ($used -and $used -gt 0) { $ratio = [math]::Round($sz / $used, 2) }
        $advice = 'ok'
        if ($ratio -and $ratio -gt 1.3) { $advice = '需要 -Compact' }
        if ($d.Managed) { $advice = 'Docker 托管：用 compact_docker_vhdx.ps1' }
        $rows += [pscustomobject]@{
            Distro      = $d.Name
            Ver         = $d.Version
            VhdxGB      = $sz
            GuestUsedGB = $used
            FatRatio    = $ratio
            Advice      = $advice
            Path        = $d.Vhdx
        }
    }
    if ($rows.Count -gt 0) { $rows | Format-Table -AutoSize | Out-String | Write-Host }

    foreach ($r in $rows) {
        if ($r.FatRatio -and $r.FatRatio -gt 1.3) {
            Write-Host ('!! ' + $r.Distro + ': vhdx ' + $r.VhdxGB + ' GB 但 guest 只用了 ' + $r.GuestUsedGB + ' GB，虚胖 ' + $r.FatRatio + 'x -> 应 -Compact') -ForegroundColor Yellow
        }
        if ($r.Advice -eq 'ok' -and $r.Ver -eq 2) {
            Write-Host ('   ' + $r.Distro + ': 尺寸健康') -ForegroundColor DarkGray
        }    }
    if ($null -ne $free -and $free -lt $MinFreeGb) {
        Write-Host ('!! 宿主 ' + $Vol + ' 只剩 ' + $free + ' GiB (< ' + $MinFreeGb + ') -- guest 接下来任何写入都会 EIO') -ForegroundColor Red
    }
}

function Invoke-Compact([string]$only) {
    if (-not (Test-Admin)) {
        Write-Host '需要管理员权限（compact vdisk 无法以普通用户执行）' -ForegroundColor Red
        Write-Host '请：右键 PowerShell -> 以管理员身份运行，再执行同一命令' -ForegroundColor Red
        return 1
    }

    $targets = @()
    foreach ($d in (Get-WslDistros)) {
        if (-not $d.Exists) { continue }
        if ($d.Version -ne 2) { continue }
        if ($only -and $d.Name -ne $only) { continue }
        $targets += $d
    }
    if ($targets.Count -eq 0) { Write-Host '未找到 WSL2 发行版 / vhdx'; return 1 }

    foreach ($d in $targets) {
        $d | Add-Member -NotePropertyName GuestUsed -NotePropertyValue (Get-GuestUsedGb $d.Name) -Force
        Log ('terminate ' + $d.Name + ' (guest_used=' + $d.GuestUsed + ' GB)')
        & wsl.exe --terminate $d.Name 2>$null | Out-Null
        # fstrim 要让 ext4 把空闲块标记出来，compact 才能回收；会短暂启动发行版
        $trim = & wsl.exe -d $d.Name -u root -- fstrim -av 2>&1
        Log ('  fstrim: ' + ((Clean ($trim -join ' ')).Trim()))
        & wsl.exe --terminate $d.Name 2>$null | Out-Null
    }
    Start-Sleep -Seconds 5

    $busy = Get-Process -Name 'vmmem*','wslservice','wslhost','docker*','com.docker*' -ErrorAction SilentlyContinue
    if ($busy) {
        Log ('!! 仍有进程可能持有 vhdx: ' + (($busy | ForEach-Object { $_.ProcessName }) -join ', '))
        Log '   请先关闭 Docker Desktop / VS Code 的 WSL 窗口，再重试 -Compact'
    }

    $rc = 0
    foreach ($d in $targets) {
        $v = $d.Vhdx
        $before = [math]::Round((Get-Item -LiteralPath $v).Length / 1GB, 2)
        $dp = Join-Path $env:TEMP ('compact_' + ($d.Name -replace '[^\w\.\-]', '_') + '.txt')
        $script = "select vdisk file=`"$v`"`r`nattach vdisk readonly`r`ncompact vdisk`r`ndetach vdisk`r`nexit`r`n"
        Set-Content -Path $dp -Value $script -Encoding ASCII

        Log ('compact ' + $d.Name + ': before=' + $before + ' GB')
        $out = & diskpart /s $dp 2>&1
        $txt = Clean ($out -join "`n")

        if ($txt -match 'must be uncompressed and unencrypted') {
            Log '!! vhdx 处于压缩/加密/稀疏态，无法 compact。处置：'
            Log ('   compact.exe /U "' + $v + '"')
            Log ('   wsl.exe --manage ' + $d.Name + ' --set-sparse false')
            $rc = 2
        }
        elseif ($txt -match 'compacted the virtual disk') {
            $after = [math]::Round((Get-Item -LiteralPath $v).Length / 1GB, 2)
            $saved = [math]::Round($before - $after, 2)
            $used = $d.GuestUsed
            $verdict = 'n/a'
            if ($used -and $used -gt 0) {
                if ($after -le ($used * 1.15)) { $verdict = 'PASS' } else { $verdict = 'FAIL' }
            }
            Log ('  after=' + $after + ' GB  saved=' + $saved + ' GB  guest_used=' + $used + ' GB  verify(<=1.15x)=' + $verdict)
            if ($verdict -eq 'FAIL') {
                Log '  !! 回收不足：可能仍有大文件未删。先跑 fuzz_disk_hygiene.sh --prune --apply 再来一次'
            }
        }
        else {
            Log '!! diskpart 未报告成功，输出尾部：'
            foreach ($l in ($txt -split "`n" | Select-Object -Last 15)) { Log ('   ' + $l) }
            $rc = 1
        }
    }

    $free = Get-VolFreeGb
    Log ('宿主 ' + $Vol + ' free = ' + $free + ' GiB（验收要求 >= ' + $MinFreeGb + '）')
    return $rc
}

function Invoke-Watch {
    Log ('watch start: vol=' + $Vol + ' minFree=' + $MinFreeGb + 'GB interval=' + $IntervalSec + 's')
    while ($true) {
        $free = Get-VolFreeGb
        foreach ($d in (Get-WslDistros)) {
            if (-not $d.Exists) { continue }
            if ($d.Version -ne 2) { continue }
            $sz = [math]::Round((Get-Item -LiteralPath $d.Vhdx).Length / 1GB, 2)
            $used = $null
            if (-not $d.Managed) { $used = Get-GuestUsedGb $d.Name }
            $ratio = $null
            if ($used -and $used -gt 0) { $ratio = [math]::Round($sz / $used, 2) }
            Log ('status ' + $d.Name + ': vhdx=' + $sz + 'GB guest_used=' + $used + 'GB ratio=' + $ratio + ' host_free=' + $free + 'GB')
        }
        if ($null -ne $free -and $free -lt $MinFreeGb) {
            Log ('!! CIRCUIT BREAKER: host free ' + $free + ' GiB < ' + $MinFreeGb + ' GiB -> wsl --shutdown')
            & wsl.exe --shutdown 2>$null | Out-Null
            Log '   已 shutdown。腾出宿主空间后 -> -Compact -> 再续跑 campaign。'
        }
        Start-Sleep -Seconds $IntervalSec
    }
}

switch ($PSCmdlet.ParameterSetName) {
    'Compact' { exit (Invoke-Compact $Distro) }
    'Watch'   { Invoke-Watch }
    default   { Show-Status }
}

