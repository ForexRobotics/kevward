# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""``config.schema`` help text in other languages (#436).

Keyed by the English help (the comment above each field in config.py), like
the report catalogs: a key whose English is missing here — a new key, or one
whose comment changed — falls back to English, and tests/test_config_help_i18n
fails until it is translated. Key names, value examples, commands and issue
numbers stay as they are inside the translations (the test checks that too).
"""

from __future__ import annotations

JA: dict[str, str] = {
    "Apply security updates when running `apply`.":
        "`apply` を実行したときに、セキュリティ更新を当てます。",
    "Apply non-security minor version upgrades. Off by default.":
        "セキュリティ以外のマイナーバージョンの更新も当てます。既定ではオフです。",
    "Allow kevward to reboot the host itself. Off by default: by default it only "
    "*reports* that a reboot is required, or schedules one in a window.":
        "kevward 自身がホストを再起動してよいかどうか。既定ではオフで、再起動が必要なことを"
        "*知らせる*か、決めた時間帯に予約するだけです。",
    "Maintenance window for scheduled reboots, local time \"HH:MM\".":
        "予約した再起動を行う時間帯。ホストの現地時刻で \"HH:MM\" の形です。",
    "Services to manage. Empty = all discovered plugins.":
        "管理するサービス。空なら、見つかったプラグインすべてです。",
    "Per-service overrides, e.g. {\"nginx\": {\"apply_minor\": true}}.":
        "サービスごとの上書き。例：{\"nginx\": {\"apply_minor\": true}}",
    "TTL for blocklist elements; they age out automatically.":
        "ブロックリストの各項目の有効期間（日）。過ぎると自動で外れます。",
    "Minimum sshd auth failures for an IP to qualify (fail2ban bans always do).":
        "ブロック候補にする sshd の認証失敗回数の下限（fail2ban が BAN したものは常に候補）。",
    "fail2ban jails to enable (#472), from the known list; see `kevward jails plan`.":
        "有効にする fail2ban の jail（#472）。kevward が知っている一覧から選びます。"
        "`kevward jails plan` で当てられるものを確かめられます。",
    "TTL (days, 1-365) for repeat offenders: banned by fail2ban's recidive jail, "
    "or with repeat_min_bans or more bans in fail2ban.log* (#470).":
        "繰り返し来る相手の有効期間（日、1〜365）。fail2ban の recidive で BAN されたか、"
        "fail2ban.log* に repeat_min_bans 回以上 BAN の記録がある IP が対象です（#470）。",
    "Ban events in fail2ban.log* that make an IP a repeat offender (#470).":
        "繰り返し来る相手とみなす、fail2ban.log* の BAN の回数（#470）。",
    "Extra CIDRs/IPs that must never be blocked (added to the built-in floor).":
        "決してブロックしない CIDR／IP の追加分（組み込みの除外に足されます）。",
    "Permanent operator-configured blocks (CIDR or IP, no TTL). The mirror of `allow`; "
    "the allowlist still always wins over these.":
        "運用者が決めた恒久的なブロック（CIDR か IP、期限なし）。`allow` の逆で、"
        "許可リストに入っているものは常にそちらが優先されます。",
    "Install a systemd unit so the blocklist is re-applied on boot.":
        "起動時にブロックリストを当て直す systemd ユニットを入れます。",
    "Top up the evidence blocklist with each daily report (new evidence added, entries "
    "still backed by evidence get a fresh TTL), on hosts where `firewall apply` has been "
    "used. Without it the whole list could expire at once 14 days after a reboot "
    "(2026-12-05).":
        "`firewall apply` を使ったホストで、毎日のレポートのたびに証拠に基づくブロックリストを"
        "補充します（新しい証拠を足し、まだ証拠のある項目は有効期間を延ばす）。これが無いと、"
        "再起動の 14 日後にリスト全体が一度に切れることがあります（2026-12-05）。",
    "In a multipass guest, never block the host's side of the NAT (the default gateway), "
    "which `multipass shell/exec` come from (#251).":
        "multipass のゲストでは、NAT のホスト側（デフォルトゲートウェイ）を決してブロック"
        "しません。`multipass shell/exec` はそこから来るためです（#251）。",
    "Optional DNSBL cross-check (off by default -> no network call).":
        "DNSBL での照合（任意）。既定ではオフで、ネットワークには問い合わせません。",
    "DNSBL zone to query (e.g. a Spamhaus DQS zone \"<key>.zen.dq.spamhaus.net\").":
        "問い合わせる DNSBL のゾーン（例：Spamhaus DQS の \"<key>.zen.dq.spamhaus.net\"）。",
    "Resolver to query directly (DNSBLs rate-limit per resolver; public ones are blocked "
    "by Spamhaus). None = system resolver from /etc/resolv.conf.":
        "直接問い合わせるリゾルバ（DNSBL はリゾルバごとに回数を制限し、公開リゾルバは "
        "Spamhaus に断られます）。None なら /etc/resolv.conf のリゾルバを使います。",
    "Only look up the top-N block candidates; cache results this many days.":
        "ブロック候補の上位 N 件だけを照会し、結果をこの日数だけ保存します。",
    "Glob patterns for authorized_keys `command=\"...\"` values that are known and "
    "expected (e.g. your own report-collection key). Matching keys are not reported; "
    "any other forced-command key still is.":
        "authorized_keys の `command=\"...\"` のうち、分かっていて想定どおりのもの"
        "（自分のレポート収集用の鍵など）の glob パターン。一致する鍵は指摘しません。"
        "それ以外の forced-command の鍵は今までどおり指摘します。",
    "Expected outbound connections, e.g. [\"tor:9001\"] (#155). Format: \"<process "
    "glob>:<port glob>\" with an optional \"@<cidr>\". Matching connections are not "
    "listed as \"unexpected outbound\" (only counted); a shell-owned socket is always "
    "reported.":
        "想定している外向きの接続。例：[\"tor:9001\"]（#155）。形式は \"<process "
        "glob>:<port glob>\" で、\"@<cidr>\" を付けることもできます。一致する接続は "
        "\"unexpected outbound\" に挙げず、数だけ数えます。シェルが持つソケットは常に指摘します。",
    "Of those, the ones that should be seen every day, e.g. [\"tor:9001\"] (#390): idle "
    "in every report for a day or more → a LOW finding.":
        "そのうち毎日見えるはずのもの。例：[\"tor:9001\"]（#390）。1 日以上どのレポートでも"
        "見えなければ LOW の指摘になります。",
    "Look up the latest kevward on PyPI (cached 6h). False for air-gapped hosts.":
        "PyPI で kevward の最新版を確かめます（6 時間キャッシュ）。外とつながらないホストでは "
        "False にします。",
    "Wall-clock budget (seconds) for the version-aware pass that looks CVEs up in "
    "Ubuntu's security data. Cached CVEs cost nothing; uncached kernel CVEs take ~5s "
    "each, so a cold host resolves only a handful per run at 45s.":
        "Ubuntu のセキュリティデータで CVE を版ごとに調べる処理にかけてよい時間（秒）。"
        "キャッシュ済みの CVE は時間がかかりませんが、未キャッシュのカーネルの CVE は 1 件"
        "約 5 秒かかるため、初回のホストでは 45 秒で数件しか調べられません。",
    "Upper bound on network lookups per run (cached CVEs are not counted).":
        "1 回の実行でネットワークに問い合わせる回数の上限（キャッシュ済みの CVE は数えません）。",
    "Lookups run this many at a time (#66). 1 restores the old sequential pass.":
        "同時に行う問い合わせの数（#66）。1 にすると、以前の 1 件ずつの処理に戻ります。",
    "apt origins whose updates count as security updates, as globs against the origin "
    "name shown by `apt-cache policy` (e.g. \"LP-PPA-ondrej-php\"). Empty by default, "
    "so nothing is reclassified silently.":
        "更新をセキュリティ更新として数える apt の origin。`apt-cache policy` が表示する "
        "origin 名に対する glob で書きます（例：\"LP-PPA-ondrej-php\"）。既定は空で、"
        "黙って分類を変えることはありません。",
    "Look up php.net release data (cached 12h) to tell whether a pending PHP upgrade from "
    "a non-security origin (ondrej/php PPA) is a security release. False for air-gapped "
    "hosts.":
        "セキュリティ以外の origin（ondrej/php PPA）から来る PHP の更新が、セキュリティ"
        "リリースかどうかを php.net のリリース情報で確かめます（12 時間キャッシュ）。"
        "外とつながらないホストでは False にします。",
    "Wall-clock limit for `apt-get install` during `apply`, in seconds. 0 = no limit. "
    "Clamped to 0 or 300..86400.":
        "`apply` 中の `apt-get install` にかけてよい時間（秒）。0 なら制限なし。"
        "0 か 300..86400 の範囲に丸めます。",
    "Language of the report's frame (headings, labels, summary lines): \"en\" "
    "(default), \"ja\" or \"de\". Finding text, JSON and CLI output stay English.":
        "レポートの枠（見出し・ラベル・まとめの行）の言語：\"en\"（既定）、\"ja\"、\"de\"。"
        "指摘の本文、JSON、CLI の出力は英語のままです。",
    "Off by default. Only the host's own config can turn it on; it is never writable "
    "through the gate itself.":
        "既定ではオフ。オンにできるのはホスト自身の設定だけで、ゲート経由では決して書けません。",
    "Allow the `self.update` op (pip install kevward==X.Y.Z as root, #190). A separate "
    "opt-in from `enabled`; off by default.":
        "`self.update` 操作（root で pip install kevward==X.Y.Z、#190）を許します。"
        "`enabled` とは別に有効にするもので、既定ではオフです。",
    "Lowest version self.update may install (rollback floor). Empty = the first release "
    "with self.update, so a stolen key cannot roll the host back to a release without the "
    "gate's safeguards.":
        "self.update が入れてよい最も低い版（巻き戻しの下限）。空なら self.update が入った"
        "最初のリリースで、鍵を盗まれてもゲートの安全策が無い版には戻せません。",
    "Shortest interval between two `report.refresh` requests (#240).":
        "`report.refresh` の要求と要求のあいだの最短の間隔（#240）。",
    "truthgate relay (#219): `truthgate.*` ops go to `<truthgate_path> ssh-gate --role "
    "<role>`. A path: never writable through the gate.":
        "truthgate への中継（#219）：`truthgate.*` 操作は `<truthgate_path> ssh-gate "
        "--role <role>` に渡します。パスなので、ゲート経由では決して書けません。",
    "`gate.capabilities` asks truthgate too; the console calls it first on every "
    "connection, so it has its own short limit.":
        "`gate.capabilities` は truthgate にも問い合わせます。コンソールは接続のたびに最初に"
        "これを呼ぶので、専用の短い時間制限があります。",
    "Addresses / CIDRs the console may operate from without a \"NEW source\" finding "
    "(#283), besides fail2ban's ignoreip and the firewall allowlist.":
        "コンソールが \"NEW source\" の指摘なしに操作してよいアドレス／CIDR（#283）。"
        "fail2ban の ignoreip とファイアウォールの許可リストに加えて使います。",
    "\"NEW source\" findings name the address's network via Team Cymru's whois (TCP 43, "
    "#393). Off by default: it sends the address to a third party. The PTR (the host's "
    "own resolver) is always shown.":
        "\"NEW source\" の指摘に、Team Cymru の whois（TCP 43、#393）で調べたアドレスの"
        "ネットワーク名を付けます。アドレスを第三者に送るので、既定ではオフです。PTR"
        "（ホスト自身のリゾルバ）は常に表示します。",
    "Run pqc-compass with each report when it is installed.":
        "pqc-compass が入っていれば、レポートのたびに実行します。",
    "The pqc-compass to run. A path: never writable through the gate.":
        "実行する pqc-compass。パスなので、ゲート経由では決して書けません。",
    "Allow ssh-gate's pqc.install / pqc.uninstall (pip as root). Off by default.":
        "ssh-gate の pqc.install／pqc.uninstall（root で pip）を許します。既定ではオフです。",
    "Lowest version pqc.install may install.":
        "pqc.install が入れてよい最も低い版。",
    "Stop a run after this many seconds (the previous result is kept).":
        "この秒数で実行を止めます（前回の結果は残ります）。",
    "Also probe these endpoints over the network (e.g. \"example.com:443\"). Empty: "
    "local configuration only.":
        "これらの接続先もネットワーク越しに調べます（例：\"example.com:443\"）。"
        "空ならローカルの設定だけを見ます。",
    "Keep one result per day for this many days.":
        "1 日 1 件の結果を、この日数だけ残します。",
    "Keep this version installed (#363); \"\" = off. Set by a signed policy.":
        "この版を入れた状態に保ちます（#363）。\"\" ならオフ。署名付きポリシーで設定します。",
    "May the auto install apt-install python3-venv when it is missing (#363).":
        "自動インストールのときに、python3-venv が無ければ apt で入れてよいかどうか（#363）。",
    "The unheardbell to run. A path: never writable through the gate.":
        "実行する unheardbell。パスなので、ゲート経由では決して書けません。",
    "Limit (seconds) for a relayed backup.* op; they return at once (jobs).":
        "中継する backup.* 操作の時間制限（秒）。どれもすぐ返ります（時間のかかる処理は"
        "ジョブ）。",
    "backup.capabilities runs on every gate.capabilities, so it has a short limit.":
        "backup.capabilities は gate.capabilities のたびに呼ぶので、短い時間制限があります。",
    "The report warns when a product has no successful backup for this many hours.":
        "製品のバックアップがこの時間（時間）以上成功していないと、レポートで知らせます。",
}

DE: dict[str, str] = {
    "Apply security updates when running `apply`.":
        "Sicherheitsupdates einspielen, wenn `apply` läuft.",
    "Apply non-security minor version upgrades. Off by default.":
        "Auch Nebenversions-Upgrades ohne Sicherheitsbezug einspielen. Standardmäßig aus.",
    "Allow kevward to reboot the host itself. Off by default: by default it only "
    "*reports* that a reboot is required, or schedules one in a window.":
        "kevward darf den Host selbst neu starten. Standardmäßig aus: dann *meldet* kevward "
        "nur, dass ein Neustart nötig ist, oder plant ihn in einem Zeitfenster.",
    "Maintenance window for scheduled reboots, local time \"HH:MM\".":
        "Wartungsfenster für geplante Neustarts, Ortszeit \"HH:MM\".",
    "Services to manage. Empty = all discovered plugins.":
        "Zu verwaltende Dienste. Leer = alle gefundenen Plugins.",
    "Per-service overrides, e.g. {\"nginx\": {\"apply_minor\": true}}.":
        "Abweichungen pro Dienst, z. B. {\"nginx\": {\"apply_minor\": true}}.",
    "TTL for blocklist elements; they age out automatically.":
        "Gültigkeit (Tage) der Sperrlisten-Einträge; danach fallen sie automatisch weg.",
    "Minimum sshd auth failures for an IP to qualify (fail2ban bans always do).":
        "Mindestzahl fehlgeschlagener sshd-Anmeldungen, ab der eine IP infrage kommt "
        "(fail2ban-Sperren immer).",
    "fail2ban jails to enable (#472), from the known list; see `kevward jails plan`.":
        "Zu aktivierende fail2ban-Jails (#472) aus der bekannten Liste; siehe "
        "`kevward jails plan`.",
    "TTL (days, 1-365) for repeat offenders: banned by fail2ban's recidive jail, "
    "or with repeat_min_bans or more bans in fail2ban.log* (#470).":
        "Gültigkeit (Tage, 1-365) für Wiederholungstäter: von fail2bans recidive-Jail "
        "gesperrt oder mit mindestens repeat_min_bans Sperren in fail2ban.log* (#470).",
    "Ban events in fail2ban.log* that make an IP a repeat offender (#470).":
        "Sperren in fail2ban.log*, ab denen eine IP als Wiederholungstäter gilt (#470).",
    "Extra CIDRs/IPs that must never be blocked (added to the built-in floor).":
        "Zusätzliche CIDRs/IPs, die nie gesperrt werden (ergänzt die eingebaute Untergrenze).",
    "Permanent operator-configured blocks (CIDR or IP, no TTL). The mirror of `allow`; "
    "the allowlist still always wins over these.":
        "Dauerhafte, vom Betreiber festgelegte Sperren (CIDR oder IP, ohne Ablauf). Das "
        "Gegenstück zu `allow`; die Erlaubnisliste hat immer Vorrang.",
    "Install a systemd unit so the blocklist is re-applied on boot.":
        "Eine systemd-Unit installieren, die die Sperrliste beim Booten neu setzt.",
    "Top up the evidence blocklist with each daily report (new evidence added, entries "
    "still backed by evidence get a fresh TTL), on hosts where `firewall apply` has been "
    "used. Without it the whole list could expire at once 14 days after a reboot "
    "(2026-12-05).":
        "Auf Hosts, auf denen `firewall apply` verwendet wurde, die beweisgestützte "
        "Sperrliste mit jedem täglichen Bericht auffüllen (neue Belege hinzufügen, noch "
        "belegte Einträge verlängern). Ohne dies könnte die ganze Liste 14 Tage nach einem "
        "Neustart auf einmal ablaufen (2026-12-05).",
    "In a multipass guest, never block the host's side of the NAT (the default gateway), "
    "which `multipass shell/exec` come from (#251).":
        "In einem multipass-Gast nie die Host-Seite des NAT (das Standard-Gateway) sperren, "
        "von der `multipass shell/exec` kommen (#251).",
    "Optional DNSBL cross-check (off by default -> no network call).":
        "Optionaler Abgleich mit einer DNSBL (standardmäßig aus, also keine Netzabfrage).",
    "DNSBL zone to query (e.g. a Spamhaus DQS zone \"<key>.zen.dq.spamhaus.net\").":
        "Abzufragende DNSBL-Zone (z. B. eine Spamhaus-DQS-Zone \"<key>.zen.dq.spamhaus.net\").",
    "Resolver to query directly (DNSBLs rate-limit per resolver; public ones are blocked "
    "by Spamhaus). None = system resolver from /etc/resolv.conf.":
        "Direkt abzufragender Resolver (DNSBLs begrenzen pro Resolver; öffentliche sperrt "
        "Spamhaus). None = System-Resolver aus /etc/resolv.conf.",
    "Only look up the top-N block candidates; cache results this many days.":
        "Nur die N wichtigsten Sperrkandidaten abfragen; Ergebnisse so viele Tage "
        "zwischenspeichern.",
    "Glob patterns for authorized_keys `command=\"...\"` values that are known and "
    "expected (e.g. your own report-collection key). Matching keys are not reported; "
    "any other forced-command key still is.":
        "Glob-Muster für bekannte und erwartete `command=\"...\"`-Werte in authorized_keys "
        "(z. B. Ihr eigener Schlüssel zum Abholen der Berichte). Passende Schlüssel werden "
        "nicht gemeldet, alle anderen forced-command-Schlüssel weiterhin.",
    "Expected outbound connections, e.g. [\"tor:9001\"] (#155). Format: \"<process "
    "glob>:<port glob>\" with an optional \"@<cidr>\". Matching connections are not "
    "listed as \"unexpected outbound\" (only counted); a shell-owned socket is always "
    "reported.":
        "Erwartete ausgehende Verbindungen, z. B. [\"tor:9001\"] (#155). Format: \"<process "
        "glob>:<port glob>\", optional mit \"@<cidr>\". Passende Verbindungen erscheinen "
        "nicht als \"unexpected outbound\" (nur gezählt); ein Socket einer Shell wird immer "
        "gemeldet.",
    "Of those, the ones that should be seen every day, e.g. [\"tor:9001\"] (#390): idle "
    "in every report for a day or more → a LOW finding.":
        "Davon diejenigen, die täglich zu sehen sein sollten, z. B. [\"tor:9001\"] (#390): "
        "einen Tag oder länger in keinem Bericht → ein LOW-Befund.",
    "Look up the latest kevward on PyPI (cached 6h). False for air-gapped hosts.":
        "Die neueste kevward-Version auf PyPI nachsehen (6 h zwischengespeichert). False "
        "für Hosts ohne Netzzugang.",
    "Wall-clock budget (seconds) for the version-aware pass that looks CVEs up in "
    "Ubuntu's security data. Cached CVEs cost nothing; uncached kernel CVEs take ~5s "
    "each, so a cold host resolves only a handful per run at 45s.":
        "Zeitbudget (Sekunden) für den versionsbezogenen Durchlauf, der CVEs in Ubuntus "
        "Sicherheitsdaten nachschlägt. Zwischengespeicherte CVEs kosten nichts; nicht "
        "gespeicherte Kernel-CVEs je ~5 s, ein neuer Host klärt bei 45 s also nur wenige "
        "pro Lauf.",
    "Upper bound on network lookups per run (cached CVEs are not counted).":
        "Höchstzahl an Netzabfragen pro Lauf (zwischengespeicherte CVEs zählen nicht).",
    "Lookups run this many at a time (#66). 1 restores the old sequential pass.":
        "So viele Abfragen laufen gleichzeitig (#66). 1 stellt den alten sequenziellen "
        "Durchlauf wieder her.",
    "apt origins whose updates count as security updates, as globs against the origin "
    "name shown by `apt-cache policy` (e.g. \"LP-PPA-ondrej-php\"). Empty by default, "
    "so nothing is reclassified silently.":
        "apt-Origins, deren Updates als Sicherheitsupdates zählen, als Glob auf den von "
        "`apt-cache policy` angezeigten Origin-Namen (z. B. \"LP-PPA-ondrej-php\"). "
        "Standardmäßig leer, damit nichts stillschweigend umgestuft wird.",
    "Look up php.net release data (cached 12h) to tell whether a pending PHP upgrade from "
    "a non-security origin (ondrej/php PPA) is a security release. False for air-gapped "
    "hosts.":
        "Release-Daten von php.net nachsehen (12 h zwischengespeichert), um zu erkennen, ob "
        "ein PHP-Upgrade aus einem Nicht-Sicherheits-Origin (ondrej/php PPA) ein "
        "Sicherheitsrelease ist. False für Hosts ohne Netzzugang.",
    "Wall-clock limit for `apt-get install` during `apply`, in seconds. 0 = no limit. "
    "Clamped to 0 or 300..86400.":
        "Zeitlimit für `apt-get install` während `apply`, in Sekunden. 0 = kein Limit. "
        "Wird auf 0 oder 300..86400 begrenzt.",
    "Language of the report's frame (headings, labels, summary lines): \"en\" "
    "(default), \"ja\" or \"de\". Finding text, JSON and CLI output stay English.":
        "Sprache des Berichtsrahmens (Überschriften, Beschriftungen, Zusammenfassungen): "
        "\"en\" (Standard), \"ja\" oder \"de\". Befundtexte, JSON und CLI-Ausgabe bleiben "
        "englisch.",
    "Off by default. Only the host's own config can turn it on; it is never writable "
    "through the gate itself.":
        "Standardmäßig aus. Nur die Konfiguration des Hosts selbst kann es einschalten; über "
        "das Gate ist es nie schreibbar.",
    "Allow the `self.update` op (pip install kevward==X.Y.Z as root, #190). A separate "
    "opt-in from `enabled`; off by default.":
        "Die Operation `self.update` erlauben (pip install kevward==X.Y.Z als root, #190). "
        "Getrennt von `enabled` freizuschalten; standardmäßig aus.",
    "Lowest version self.update may install (rollback floor). Empty = the first release "
    "with self.update, so a stolen key cannot roll the host back to a release without the "
    "gate's safeguards.":
        "Niedrigste Version, die self.update installieren darf (Untergrenze für Rollbacks). "
        "Leer = das erste Release mit self.update, damit ein gestohlener Schlüssel den Host "
        "nicht auf ein Release ohne die Schutzmechanismen des Gates zurücksetzen kann.",
    "Shortest interval between two `report.refresh` requests (#240).":
        "Kürzester Abstand zwischen zwei `report.refresh`-Anfragen (#240).",
    "truthgate relay (#219): `truthgate.*` ops go to `<truthgate_path> ssh-gate --role "
    "<role>`. A path: never writable through the gate.":
        "Weiterleitung an truthgate (#219): `truthgate.*`-Operationen gehen an "
        "`<truthgate_path> ssh-gate --role <role>`. Ein Pfad: über das Gate nie schreibbar.",
    "`gate.capabilities` asks truthgate too; the console calls it first on every "
    "connection, so it has its own short limit.":
        "`gate.capabilities` fragt auch truthgate; die Konsole ruft es bei jeder Verbindung "
        "zuerst auf, daher hat es ein eigenes kurzes Limit.",
    "Addresses / CIDRs the console may operate from without a \"NEW source\" finding "
    "(#283), besides fail2ban's ignoreip and the firewall allowlist.":
        "Adressen / CIDRs, von denen die Konsole ohne \"NEW source\"-Befund arbeiten darf "
        "(#283), zusätzlich zu fail2bans ignoreip und der Firewall-Erlaubnisliste.",
    "\"NEW source\" findings name the address's network via Team Cymru's whois (TCP 43, "
    "#393). Off by default: it sends the address to a third party. The PTR (the host's "
    "own resolver) is always shown.":
        "\"NEW source\"-Befunde nennen das Netz der Adresse über das whois von Team Cymru "
        "(TCP 43, #393). Standardmäßig aus, da die Adresse an Dritte geht. Der PTR (über den "
        "eigenen Resolver des Hosts) wird immer angezeigt.",
    "Run pqc-compass with each report when it is installed.":
        "pqc-compass bei jedem Bericht ausführen, wenn es installiert ist.",
    "The pqc-compass to run. A path: never writable through the gate.":
        "Das auszuführende pqc-compass. Ein Pfad: über das Gate nie schreibbar.",
    "Allow ssh-gate's pqc.install / pqc.uninstall (pip as root). Off by default.":
        "pqc.install / pqc.uninstall von ssh-gate erlauben (pip als root). Standardmäßig aus.",
    "Lowest version pqc.install may install.":
        "Niedrigste Version, die pqc.install installieren darf.",
    "Stop a run after this many seconds (the previous result is kept).":
        "Einen Lauf nach so vielen Sekunden abbrechen (das vorige Ergebnis bleibt).",
    "Also probe these endpoints over the network (e.g. \"example.com:443\"). Empty: "
    "local configuration only.":
        "Diese Endpunkte zusätzlich über das Netz prüfen (z. B. \"example.com:443\"). Leer: "
        "nur die lokale Konfiguration.",
    "Keep one result per day for this many days.":
        "Ein Ergebnis pro Tag so viele Tage lang aufbewahren.",
    "Keep this version installed (#363); \"\" = off. Set by a signed policy.":
        "Diese Version installiert halten (#363); \"\" = aus. Wird per signierter Richtlinie "
        "gesetzt.",
    "May the auto install apt-install python3-venv when it is missing (#363).":
        "Ob die automatische Installation python3-venv per apt nachinstallieren darf, wenn es "
        "fehlt (#363).",
    "The unheardbell to run. A path: never writable through the gate.":
        "Das auszuführende unheardbell. Ein Pfad: über das Gate nie schreibbar.",
    "Limit (seconds) for a relayed backup.* op; they return at once (jobs).":
        "Zeitlimit (Sekunden) für eine weitergeleitete backup.*-Operation; sie kehren "
        "sofort zurück (Jobs).",
    "backup.capabilities runs on every gate.capabilities, so it has a short limit.":
        "backup.capabilities läuft bei jedem gate.capabilities, daher hat es ein kurzes "
        "Limit.",
    "The report warns when a product has no successful backup for this many hours.":
        "Der Bericht warnt, wenn ein Produkt so viele Stunden keine erfolgreiche Sicherung "
        "hatte.",
}

CATALOGS: dict[str, dict[str, str]] = {"ja": JA, "de": DE}


def translate(text: str, lang: str | None) -> str:
    """The help in ``lang``; English when there is no translation (yet)."""
    if not text or not lang or lang == "en":
        return text
    return CATALOGS.get(lang, {}).get(text, text)
