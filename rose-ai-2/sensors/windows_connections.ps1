# R.O.S.E. Windows connection sensor (read-only, opt-in).
# Run in Windows PowerShell (not WSL) with ROSE_AI_TOKEN configured.
param(
  [ValidateRange(5,3600)][int]$IntervalSeconds = 30,
  [switch]$Once,
  [ValidateRange(1,60)][int]$TimeoutSeconds = 10
)
$ErrorActionPreference = "Stop"
$endpoint = "http://127.0.0.1:8010/soc/windows/snapshot"
$token = [Environment]::GetEnvironmentVariable("ROSE_AI_TOKEN")
if ([string]::IsNullOrEmpty($token) -or $token.Length -lt 32) {
  throw "Set ROSE_AI_TOKEN to the same 32+ character token as R.O.S.E. backend."
}
Write-Host "R.O.S.E. Windows sensor: read-only TCP/UDP connection metadata; Ctrl+C to stop."
do {
  try {
    $processNames = @{}
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object {
      if ($_.ProcessId -and $_.Name) { $processNames[[int]$_.ProcessId] = [string]$_.Name }
    }
    $dnsNames = @{}
    # Read Windows' existing DNS cache only; no new DNS requests.
    Get-DnsClientCache -ErrorAction SilentlyContinue | ForEach-Object {
      if ($_.Data -and $_.Entry -and ([string]$_.Type -in @('1','28','A','AAAA'))) {
        $dnsNames[[string]$_.Data] = [string]$_.Entry
      }
    }
    $tcp = @(Get-NetTCPConnection -ErrorAction Stop | Select-Object -First 1800 | ForEach-Object {
      @{ protocol="tcp"; local_address=[string]$_.LocalAddress; local_port=[int]$_.LocalPort; remote_address=[string]$_.RemoteAddress; remote_port=[int]$_.RemotePort; state=[string]$_.State; pid=[int]$_.OwningProcess; process_name=[string]$processNames[[int]$_.OwningProcess]; remote_hostname=[string]$dnsNames[[string]$_.RemoteAddress] }
    })
    $udp = @(Get-NetUDPEndpoint -ErrorAction Stop | Select-Object -First 200 | ForEach-Object {
      @{ protocol="udp"; local_address=[string]$_.LocalAddress; local_port=[int]$_.LocalPort; remote_address=""; remote_port=0; state="listening"; pid=[int]$_.OwningProcess; process_name=[string]$processNames[[int]$_.OwningProcess]; remote_hostname="" }
    })
    # Passive neighbor cache: no ping sweeps, port scans, or remote probing.
    $neighbors = @(Get-NetNeighbor -ErrorAction SilentlyContinue |
      Where-Object { $_.State -in @('Reachable','Stale','Delay','Probe','Permanent') -and $_.LinkLayerAddress -and $_.LinkLayerAddress -notmatch '^(00[-:]?){5}00$|^(ff[-:]?){5}ff |
      Select-Object -First 100 | ForEach-Object {
        @{ address=[string]$_.IPAddress; mac_address=[string]$_.LinkLayerAddress; hostname=[string]$dnsNames[[string]$_.IPAddress]; interface_index=[int]$_.InterfaceIndex }
      })
    $payload = @{ neighbors=$neighbors; hostname=$env:COMPUTERNAME; collected_at=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds(); connections=@($tcp)+@($udp) } | ConvertTo-Json -Depth 5 -Compress
    $result = Invoke-RestMethod -Uri $endpoint -Method Post -Headers @{ Authorization="Bearer $token" } -ContentType "application/json" -Body $payload -TimeoutSec $TimeoutSeconds
    Write-Host ("Sent {0} connection records at {1}" -f $result.connections, (Get-Date -Format "HH:mm:ss"))
  } catch {
    $statusCode = $null
    if ($_.Exception.Response) { try { $statusCode = [int]$_.Exception.Response.StatusCode } catch {} }
    if ($statusCode -eq 401 -or $statusCode -eq 403) {
      Write-Warning "Sensor authorization rejected ($statusCode). Confirm the Windows and WSL ROSE_AI_TOKEN values match."
    } elseif ($statusCode -eq 422) {
      Write-Warning "Sensor snapshot rejected (HTTP 422). Check the backend logs for validation details."
    } elseif ($statusCode) {
      Write-Warning ("Sensor upload HTTP " + $statusCode + ": " + $_.Exception.Message)
    } else {
      Write-Warning ("Sensor connection failed: " + $_.Exception.Message + ". Check WSL backend on Windows localhost port 8010.")
    }
  }
  if (-not $Once) { Start-Sleep -Seconds $IntervalSeconds }
} while (-not $Once)
 -and $_.IPAddress -and $_.IPAddress -notmatch '%' } |
      Select-Object -First 100 | ForEach-Object {
        @{ address=[string]$_.IPAddress; mac_address=[string]$_.LinkLayerAddress; hostname=[string]$dnsNames[[string]$_.IPAddress]; interface_index=[int]$_.InterfaceIndex }
      })
    $payload = @{ neighbors=$neighbors; hostname=$env:COMPUTERNAME; collected_at=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds(); connections=@($tcp)+@($udp) } | ConvertTo-Json -Depth 5 -Compress
    $result = Invoke-RestMethod -Uri $endpoint -Method Post -Headers @{ Authorization="Bearer $token" } -ContentType "application/json" -Body $payload -TimeoutSec 10
    Write-Host ("Sent {0} connection records at {1}" -f $result.connections, (Get-Date -Format "HH:mm:ss"))
  } catch {
    Write-Warning ("Sensor upload failed: " + $_.Exception.Message + ". Confirm WSL backend is reachable on Windows localhost.")
  }
  if (-not $Once) { Start-Sleep -Seconds $IntervalSeconds }
} while (-not $Once)
