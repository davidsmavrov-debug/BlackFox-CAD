# IngeTrazo catalog downloads

Run the following PowerShell command from the repository root to see download counts per catalog asset and version.

    powershell -File tools/Get-CatalogDownloads.ps1

For each new extension version, upload a dedicated release asset whose name ends in **-catalog.zip** or **-catalog.py**. Use that asset's HTTPS release download URL in the IngeTrazo catalog entry and submit the hash of the exact asset. Keep the existing manual installation link separate.

GitHub counts downloads of the dedicated asset. This can include the IngeTrazo website and app, catalog validation, updates, repeat downloads, and anybody who opens the asset directly. The figures measure package downloads. Older raw GitHub URLs provide no comparable per-file count.

[GitHub release asset documentation](https://docs.github.com/en/rest/releases/assets#get-a-release-asset)

## GitHub sidebar

When publishing a stable BlackFox release, select **Set as latest release** on GitHub, or send **make_latest: true** (as a string) in the release API request. This makes the sidebar follow publication order across the tools' separate version numbers. Verify the result at the [latest release link](https://github.com/davidsmavrov-debug/BlackFox-CAD/releases/latest).
