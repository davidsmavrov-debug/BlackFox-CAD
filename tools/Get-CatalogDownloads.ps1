# List public GitHub release assets reserved for IngeTrazo catalog delivery.
[CmdletBinding()]
param()

$headers = @{ Accept = 'application/vnd.github+json'; 'User-Agent' = 'BlackFox-CAD-downloads' }
$uri = 'https://api.github.com/repos/davidsmavrov-debug/BlackFox-CAD/releases'
$page = 1
do {
    $response = Invoke-RestMethod ("${uri}?per_page=100&page=$page") -Headers $headers -ErrorAction Stop
    $releases = @($response)
    foreach ($release in $releases) {
        foreach ($asset in $release.assets) {
            if ($asset.name -match '-catalog\.(zip|py)$') {
                [pscustomobject]@{
                    Release = $release.tag_name
                    Asset = $asset.name
                    Downloads = $asset.download_count
                }
            }
        }
    }
    $page++
} while ($releases.Count -eq 100)
