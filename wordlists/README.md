# QSight information-gathering wordlists

Curated directory/path dictionaries used by `ffuf_scan` for active web path discovery.
The files are copied from the operator-provided `DirDict` collection and keep their
original names so they can be referenced directly.

| Profile | File | Focus |
|---|---|---|
| dir | dir-9.6k.txt | general web directories |
| backup | Backup-5.7k.txt | backups, git/svn, config leaks |
| backup-large | Backup-4.2w.txt | larger backup sweep |
| admin | admindir-1.2w.txt | admin panels / management paths |
| php | php-3.2k.txt | PHP paths |
| spring | spring-0.4k.txt | Spring / actuator |
| spring-small | xiaotc-spring-0.3k.txt | compact Spring list |
| jsp | jsp-4.2k.txt | JSP paths |
| asp | asp-2.6k.txt | ASP paths |
| aspx | aspx-4.8w.txt | large ASPX list |
| editor | editor-4.5k.txt | rich-text editors / uploaders |
| wordpress | xiaotc-wordpress-7.7k.txt | WordPress |
| weblog | xiaotc-weblog-2.5k.txt | logs |
| phpmyadmin | xiaotc-phpmyadmin-6.4k.txt | phpMyAdmin |

Usage: planner chooses `profile` + `basis` + `max_words`; worker runs `ffuf_scan(url="http://target/FUZZ", profile="dir", basis="...", max_words=2000)`.
Use `profile="backup"` / `profile="admin"` for focused follow-up sweeps.
Use `QS_WORDLIST_DIR` or `data/wordlists/` to override with local dictionaries.

## Executor-generated dictionaries

`ffuf_scan` also accepts `words=[...]` (or fixed profiles/wordlist). The executor may generate
its own candidates from observed JS routes, endpoints, fingerprints and business words; no need
to restrict to the bundled profiles. A `basis` and the task-level scan budget still apply.
