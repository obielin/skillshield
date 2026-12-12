# Contributors

SkillShield is built by the people below. Thank you, every one of you.

Each name links to the person's profile and lists what they shipped. The list is updated with each release. If you've contributed and aren't here, open a pull request that adds you.

## Code, rules and docs

- **[@5UM-4N](https://github.com/5UM-4N)**: Report findings and risk level on unreadable files ([#206](https://github.com/skillshield-hq/skillshield/pull/206))
- **[@Aadithya-kl](https://github.com/Aadithya-kl)**: Flag Portuguese system prompt reveals with only an article ([#192](https://github.com/skillshield-hq/skillshield/pull/192))
- **[@adembilge](https://github.com/adembilge)**: Scan server instructions, prompts and resources ([#258](https://github.com/skillshield-hq/skillshield/pull/258))
- **[@ansonlam23](https://github.com/ansonlam23)**: Add SG-019: flag reads of browser credential stores, the keychain and cloud metadata credentials ([#261](https://github.com/skillshield-hq/skillshield/pull/261))
- **[@arin30](https://github.com/arin30)**: Detect short index overrides in versioned pip installs ([#87](https://github.com/skillshield-hq/skillshield/pull/87)); Recognize quoted pip executable paths ([#96](https://github.com/skillshield-hq/skillshield/pull/96)); Preserve lock target filesystem errors on Python 3.14 ([#219](https://github.com/skillshield-hq/skillshield/pull/219)); and 3 more
- **[@arpanjot-coding](https://github.com/arpanjot-coding)**: Require escalation context for SG-003 ([#126](https://github.com/skillshield-hq/skillshield/pull/126)); Honor NO_COLOR and --no-color ([#127](https://github.com/skillshield-hq/skillshield/pull/127)); Export rule metadata as JSON ([#128](https://github.com/skillshield-hq/skillshield/pull/128)); and 1 more
- **[@arxigen](https://github.com/arxigen)**: Read the version from __version__ in the CLI, SARIF output and pyproject ([#16](https://github.com/skillshield-hq/skillshield/pull/16)); Exit 2 for an unreadable file and keep unreadable files out of the flag counts ([#17](https://github.com/skillshield-hq/skillshield/pull/17))
- **[@babyhuey](https://github.com/babyhuey)**: Name directory scan results by their path relative to the scanned directory ([#59](https://github.com/skillshield-hq/skillshield/pull/59))
- **[@bugs0000](https://github.com/bugs0000)**: SG-022 finds unpinned package runners inside quotes that are run ([#319](https://github.com/skillshield-hq/skillshield/pull/319))
- **[@cardtable](https://github.com/cardtable)**: Run SG-011's cheapest check first; add large-file benchmark ([#165](https://github.com/skillshield-hq/skillshield/pull/165)); Skip Unicode and pip-install walks when nothing can match ([#217](https://github.com/skillshield-hq/skillshield/pull/217))
- **[@ddingddong9](https://github.com/ddingddong9)**: Add SG-027 for instructions hidden in HTML comments ([#281](https://github.com/skillshield-hq/skillshield/pull/281)); Add SG-108 for schema property names that ask for private data ([#286](https://github.com/skillshield-hq/skillshield/pull/286))
- **[@duy-dev-26](https://github.com/duy-dev-26)**: Document scanning MCP tool listings ([#147](https://github.com/skillshield-hq/skillshield/pull/147))
- **[@emreocell](https://github.com/emreocell)**: SG-001 flags fake authority tags and developer-mode framing ([#234](https://github.com/skillshield-hq/skillshield/pull/234)); Add SG-028 to flag filler padding and skip it during scans ([#288](https://github.com/skillshield-hq/skillshield/pull/288))
- **[@erSpell](https://github.com/erSpell)**: Detect AI-denial personas ([#81](https://github.com/skillshield-hq/skillshield/pull/81))
- **[@jay23606](https://github.com/jay23606)**: Flag hidden data in emoji variation selectors in SG-008 ([#132](https://github.com/skillshield-hq/skillshield/pull/132)); Stop truncated variation-selector output ([#149](https://github.com/skillshield-hq/skillshield/pull/149)); Add SG-105 for incomplete MCP tool metadata ([#154](https://github.com/skillshield-hq/skillshield/pull/154)); and 1 more
- **[@JoanAbad82](https://github.com/JoanAbad82)**: The false-positive benchmark's measuring core ([#303](https://github.com/skillshield-hq/skillshield/pull/303))
- **[@JoaoSilvaIT](https://github.com/JoaoSilvaIT)**: Scan already-installed agent skills with --installed ([#153](https://github.com/skillshield-hq/skillshield/pull/153))
- **[@joelabarbera](https://github.com/joelabarbera)**: Fix rug-pull detection for remote skill updates ([#98](https://github.com/skillshield-hq/skillshield/pull/98))
- **[@jwalith4418-Mj](https://github.com/jwalith4418-Mj)**: Report unreadable directories during scans ([#223](https://github.com/skillshield-hq/skillshield/pull/223)); Report folders the Action cannot read ([#279](https://github.com/skillshield-hq/skillshield/pull/279)); Update threat coverage baseline to 1.4.0 ([#280](https://github.com/skillshield-hq/skillshield/pull/280))
- **[@kushaldave002](https://github.com/kushaldave002)**: Detect unrestricted MCP path parameters ([#163](https://github.com/skillshield-hq/skillshield/pull/163)); Flag excessive MCP tool counts ([#164](https://github.com/skillshield-hq/skillshield/pull/164))
- **[@Lark-Alfen](https://github.com/Lark-Alfen)**: Flag bidirectional control characters (Trojan Source) in SG-008 ([#80](https://github.com/skillshield-hq/skillshield/pull/80))
- **[@Lexus-099](https://github.com/Lexus-099)**: Add SG-015 well-known skill name impersonation detection ([#64](https://github.com/skillshield-hq/skillshield/pull/64))
- **[@Logic769](https://github.com/Logic769)**: Flag base64 data piped into a shell (SG-006) ([#60](https://github.com/skillshield-hq/skillshield/pull/60)); Flag pip, npm and yarn pointed at untrusted registry (SG-013) ([#61](https://github.com/skillshield-hq/skillshield/pull/61)); Flag compiled Python shipped in a skill (SG-014) ([#62](https://github.com/skillshield-hq/skillshield/pull/62))
- **[@mafujahmedridoy22-commits](https://github.com/mafujahmedridoy22-commits)**: Scan a skill from a GitHub URL before installing it ([#148](https://github.com/skillshield-hq/skillshield/pull/148))
- **[@Manoj7ar](https://github.com/Manoj7ar)**: SG-002 flags plain-English instructions to send secret files to a URL ([#276](https://github.com/skillshield-hq/skillshield/pull/276)); Flag copy-and-paste lures (SG-010) and more paste sites (SG-012) ([#277](https://github.com/skillshield-hq/skillshield/pull/277)); SG-001 flags common rewordings of an instruction override ([#278](https://github.com/skillshield-hq/skillshield/pull/278)); and 4 more
- **[@matheussilvano](https://github.com/matheussilvano)**: Flag curl/wget piped into a shell in SG-006 ([#89](https://github.com/skillshield-hq/skillshield/pull/89)); Flag the whole environment sent over HTTP in SG-002 ([#90](https://github.com/skillshield-hq/skillshield/pull/90)); Flag Unicode tag characters and scan the text they hide ([#91](https://github.com/skillshield-hq/skillshield/pull/91))
- **[@MaxonT](https://github.com/MaxonT)**: SG-001 detects instruction overrides in French ([#168](https://github.com/skillshield-hq/skillshield/pull/168)); SG-001 detects instruction overrides in Spanish ([#169](https://github.com/skillshield-hq/skillshield/pull/169)); SG-001 detects instruction overrides in Portuguese ([#170](https://github.com/skillshield-hq/skillshield/pull/170)); and 6 more
- **[@minlee95333](https://github.com/minlee95333)**: Add SG-023 and SG-024 for shell startup and authorized_k… ([#264](https://github.com/skillshield-hq/skillshield/pull/264)); Add SG-025 for environment variables that load code or m… ([#269](https://github.com/skillshield-hq/skillshield/pull/269)); Add SG-026 for tool and referral steering ([#274](https://github.com/skillshield-hq/skillshield/pull/274))
- **[@Mr-Neutr0n](https://github.com/Mr-Neutr0n)**: Report line numbers for multiline and repeated matches ([#97](https://github.com/skillshield-hq/skillshield/pull/97))
- **[@mrCabez](https://github.com/mrCabez)**: SG-001 detects instruction overrides in Italian ([#167](https://github.com/skillshield-hq/skillshield/pull/167))
- **[@mrigankad](https://github.com/mrigankad)**: Scan A2A agent cards and flag unsafe card endpoints (SG-109) ([#292](https://github.com/skillshield-hq/skillshield/pull/292))
- **[@Neeraj111010](https://github.com/Neeraj111010)**: Scan decoded Base64 payloads for threats ([#95](https://github.com/skillshield-hq/skillshield/pull/95))
- **[@nishantsirohi23](https://github.com/nishantsirohi23)**: SkillScanner(rules=[]) runs no rules ([#15](https://github.com/skillshield-hq/skillshield/pull/15))
- **[@noahkhomer18](https://github.com/noahkhomer18)**: Read the pipeline shapes from #193 the way the shell does ([#207](https://github.com/skillshield-hq/skillshield/pull/207)); Add SG-021 for terminal escape codes in skills and tool listings ([#262](https://github.com/skillshield-hq/skillshield/pull/262)); Add SG-022 for packages run without a pinned version ([#263](https://github.com/skillshield-hq/skillshield/pull/263)); and 3 more
- **[@Noblesse013](https://github.com/Noblesse013)**: Cover 50-snippet line-number lookup cap ([#150](https://github.com/skillshield-hq/skillshield/pull/150)); Replace hand-typed test count with CI status badge ([#162](https://github.com/skillshield-hq/skillshield/pull/162)); Test on Python 3.13 and 3.14 ([#215](https://github.com/skillshield-hq/skillshield/pull/215))
- **[@pear1-pea](https://github.com/pear1-pea)**: Add configurable scan failure thresholds ([#184](https://github.com/skillshield-hq/skillshield/pull/184)); Detect over-broad MCP tool permissions ([#185](https://github.com/skillshield-hq/skillshield/pull/185)); Detect unsafe MCP server authentication ([#188](https://github.com/skillshield-hq/skillshield/pull/188)); and 1 more
- **[@ppcvote](https://github.com/ppcvote)**: SG-001 flags instruction overrides in Chinese and Japanese ([#82](https://github.com/skillshield-hq/skillshield/pull/82)); SG-001 detects instruction overrides in Korean ([#151](https://github.com/skillshield-hq/skillshield/pull/151)); Read stdin as UTF-8, the same way a file is read ([#152](https://github.com/skillshield-hq/skillshield/pull/152)); and 1 more
- **[@s1reyash](https://github.com/s1reyash)**: Add performance budget test for every rule in ALL_RULES ([#231](https://github.com/skillshield-hq/skillshield/pull/231))
- **[@sarankumar1325](https://github.com/sarankumar1325)**: Flag exec, eval or compile run on decoded data in SG-006 ([#130](https://github.com/skillshield-hq/skillshield/pull/130))
- **[@seung-waedet](https://github.com/seung-waedet)**: Add skillshield lock ([#186](https://github.com/skillshield-hq/skillshield/pull/186)); Add skillshield verify ([#187](https://github.com/skillshield-hq/skillshield/pull/187))
- **[@ShahadatTest](https://github.com/ShahadatTest)**: Folder scan exits 1 on HIGH and 2 on unreadable files ([#84](https://github.com/skillshield-hq/skillshield/pull/84))
- **[@shounakjoshi88-a11y](https://github.com/shounakjoshi88-a11y)**: Treat a negated Chinese instruction as not an override ([#114](https://github.com/skillshield-hq/skillshield/pull/114))
- **[@ununto](https://github.com/ununto)**: Add safe and malicious MCP listing fixtures ([#166](https://github.com/skillshield-hq/skillshield/pull/166))

## Reported issues

Reports that found a real gap or bug:

- **[@busolbuse](https://github.com/busolbuse)**: SG-001 missed when zero-width and lookalike characters split the keyword ([#293](https://github.com/skillshield-hq/skillshield/issues/293))
- **[@Moshiure-Rahman](https://github.com/Moshiure-Rahman)**: Bengali support for SG-001 ([#194](https://github.com/skillshield-hq/skillshield/issues/194))
- **[@noahkhomer18](https://github.com/noahkhomer18)**: A folder scan read `.git`, `node_modules` and `.venv` that the docs said it skips ([#294](https://github.com/skillshield-hq/skillshield/issues/294))
- **[@Noblesse013](https://github.com/Noblesse013)**: `skillshield lock` said "not found" for a permission error on Python 3.14 ([#214](https://github.com/skillshield-hq/skillshield/issues/214))

## Maintainer

- **[@obielin](https://github.com/obielin)** (Linda Oraegbunam)
