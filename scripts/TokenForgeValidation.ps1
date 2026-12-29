function Read-TokenForgeValidationRegistry {
    param([string]$TestsDirectory)

    Get-Content -LiteralPath (Join-Path $TestsDirectory 'presets.json') -Raw | ConvertFrom-Json
}

function Resolve-TokenForgePesterPaths {
    param([string]$TestsDirectory, $Names)

    if ($Names -isnot [array] -or !$Names.Count -or ($Names | Sort-Object -Unique).Count -ne $Names.Count) {
        throw 'Empty or duplicate Pester selection.'
    }
    foreach ($name in $Names) {
        if ($name -isnot [string] -or $name -cnotmatch '\A[A-Za-z0-9_.-]+\.Tests\.ps1\z') {
            throw 'Invalid Pester filename.'
        }
        $path = Join-Path $TestsDirectory $name
        if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw 'Missing Pester suite.' }
        $path
    }
}
