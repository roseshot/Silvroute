# Routing resources

Current shadowTUN listeners require only the upstream [geosite.dat](https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat) file when GeoSite selectors are enabled. With the opt-in Direct domain GeoIP option and DAT mode (the default), also install [geoip-only-cn-private.dat](https://github.com/Loyalsoldier/geoip/releases/latest/download/geoip-only-cn-private.dat) from Loyalsoldier/geoip; only CN is loaded. The two databases have independent upstream release tags. General IP-only GeoIP remains outside the current routing scope. Verify upstream SHA-256 checksums before manual installation.

Use **Update routing databases** to download and verify GeoSite and, if the option is enabled, GeoIP in one staged generation. Each complete download is staged in a set-* directory, then activated by atomically replacing the current marker. A failed update does not activate a partial set. To use manually installed files again, stop shadowTUN and remove the current marker. Old set-* directories may be deleted while the application is stopped, except the active generation named in current.

## Optional MMDB database

Place a trusted MaxMind-format country or city database at `resources/geoip.mmdb` beside the executable's other resources. Verify its publisher's checksum or signature before installation. A local MMDB is never downloaded or overwritten by the DAT update command. It is loaded only when the optional CN gate is enabled and the selected format is `mmdb` or `both`.

Set `[routing].geoip_database` to `dat`, `mmdb` or `both`, or select the format on the Routing page. `both` requires both databases to classify the candidate as CN. Missing or invalid selected files prevent startup; missing country records and lookup errors never authorize Direct. The 64 MiB size limit and structural verification apply to MMDB files. Only `country.iso_code` is used; ASN and registered-country data do not authorize Direct. No new general IP-only routing behavior is introduced.
