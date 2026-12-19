# Only dictionary keys leave this process. Never forward raw messages or exceptions.
function Get-GdidSignal {
    param([string]$Text)
    $terms = [ordered]@{
        permissions = 'access denied|unauthorized|permission|elevat|not.admin'
        state = 'state|snapshot|backup|corrupt|invalid.json'
        rollback = 'undo|revert|restor|rollback|recover'
        service = 'service|startup|disabled'
        policy = 'registry|policy|policies'
        network = 'dns|offline|unreachable|network|connectivity|timeout'
        firewall = 'firewall|rule'
        hosts = 'hosts|encoding|newline'
        compatibility = 'unsupported|compatib|version|windows.update'
        regression = 'regression|used to work|previously worked|after.upgrad'
        dataLoss = 'data loss|lost data|deleted|overwrit|missing file'
        conflict = 'conflict|drift|changed externally'
        busy = 'busy|locked|concurrent'
        inconclusive = 'inconclusive|skipped'
        failure = 'fail|error|exception'
        success = '\bpass\b|healthy|succeeded'
        documentation = 'documentation|readme|instructions'
    }
    foreach ($key in $terms.Keys) {
        if ($Text -match $terms[$key]) { $key }
    }
}
function New-GdidJevRequest {
    param([string]$Text)
    $signals = @(Get-GdidSignal $Text)
    if (!$signals.Count) { return }
    [ordered]@{
        model = 'jev-latest'
        state = [ordered]@{ product='GDIDie'; signals=$signals }
        questions = [ordered]@{
            category = [ordered]@{
                type='choice'
                instructions='Which support queue should review these local diagnostic tags? Use unknown for insufficient evidence.'
                criteria=[ordered]@{
                    recovery='State loss, incomplete rollback or damaged backup'
                    compatibility='Version or platform regression'
                    configuration='Permissions, configuration or system conflict'
                    connectivity='Network or measurement problems'
                    documentation='Instructions and help'
                    unknown='No clear issue'
                }
            }
            severity = [ordered]@{
                type='choice'
                instructions='Estimate triage priority for a human reviewer from the supplied signals.'
                criteria=[ordered]@{
                    high='Risk of data loss or failed recovery'
                    medium='Configuration or compatibility problem'
                    low='Informational or documentation issue'
                    unknown='Insufficient evidence'
                }
            }
        }
    }
}
function ConvertTo-GdidJevBody($Request) {
    ConvertTo-Json $Request -Compress -Depth 8
}
function Send-GdidJevRequest {
    param($Request,[Security.SecureString]$Key,[switch]$ListModels)
    Add-Type -AssemblyName System.Net.Http
    $handler = [System.Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    $client = [System.Net.Http.HttpClient]::new($handler)
    $body=$null
    $response=$null
    try {
        $client.Timeout = [TimeSpan]::FromSeconds(15)
        $credential=[Net.NetworkCredential]::new('', $Key)
        if (![regex]::IsMatch($credential.Password,'\A[!-~]{1,1280}\z')) { throw 'Invalid key characters or length' }
        $client.DefaultRequestHeaders.Authorization = [System.Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer',$credential.Password)
        if ($ListModels) {
            $response = $client.GetAsync('https://api.typesafe.ai/v1/models').GetAwaiter().GetResult()
        } else {
            $body = [System.Net.Http.StringContent]::new((ConvertTo-GdidJevBody $Request),[Text.Encoding]::UTF8,'application/json')
            $response = $client.PostAsync('https://api.typesafe.ai/v1/systemone',$body).GetAwaiter().GetResult()
        }
        if (!$response.IsSuccessStatusCode) { return @{http=[int]$response.StatusCode} }
        $response.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json
    } finally {
        if ($response) { $response.Dispose() }
        if ($body) { $body.Dispose() }
        $client.Dispose()
    }
}
function Get-GdidAdvice {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text,[switch]$UseJev,[switch]$PreviewJev)
    $ErrorActionPreference='Stop'
    if ($PreviewJev -and $UseJev) { throw 'PreviewJev and UseJev are mutually exclusive' }
    $request = New-GdidJevRequest $Text
    $out = [ordered]@{Status='OFFLINE';Signals=@();RequiresHumanReview=$true}
    if (!$request) { $out.Status='NO_SIGNALS'; return [pscustomobject]$out }
    $out.Signals = $request.state.signals
    if ($PreviewJev) {
        $out.Status='PREVIEW'
        $out.Endpoint='https://api.typesafe.ai/v1/systemone'
        $out.Body=ConvertTo-GdidJevBody $request
        return [pscustomobject]$out
    }
    if (!$UseJev -or !$PSCmdlet.ShouldProcess('TypeSafe API','Send only approved diagnostic tags')) { return [pscustomobject]$out }
    $key=$null
    try {
        $key=Get-GdidJevKey
        if (!$key) {
            $out.Status='KEY_MISSING'
            $out.Help='Run .\Suppress-GDID.ps1 -SetupJev or set TYPESAFE_API_KEY.'
            return [pscustomobject]$out
        }
        $data = Send-GdidJevRequest -Request $request -Key $key
        if ($data.http -is [int]) { $out.Status='HTTP_ERROR'; $out.HttpStatus=$data.http; return [pscustomobject]$out }
        $result = @{}
        foreach ($name in 'category','severity') {
            $a = $data.answers.$name
            if ($a.type -cne 'choice' -or $a.choice -isnot [string] -or
                $a.choice -cnotin $request.questions[$name].criteria.Keys -or
                $a.confidence -isnot [ValueType] -or $a.confidence -is [bool] -or
                !([double]$a.confidence -ge 0 -and [double]$a.confidence -le 1)) { throw 'Invalid answer' }
            $result[$name]=$a.choice
            $result[$name+'Confidence']=[double]$a.confidence
        }
        foreach ($k in $result.Keys) { $out[$k]=$result[$k] }
        $out.Status='ADVISORY'
    } catch { $out.Status='UNAVAILABLE' }
    finally { if ($key) { $key.Dispose() } }
    [pscustomobject]$out
}
