# Challenges & Lessons Learned

The interesting part of building NetSentinel was rarely the happy path. Most steps had a moment where something broke in a way that forced me to understand a layer I had been treating as a black box. This document is a log of those moments — what went wrong, why, and what fixed it.

It is written for myself a year from now and for anyone reviewing the project.

---

## Step 5 — Feature extraction: the divide-by-zero that wasn't obvious

**Problem.** While computing per-flow features I derived `bytes/duration` to get a throughput value. Some flows had only one packet. With one packet there is no elapsed duration → `duration = 0` → division by zero → `NaN` cells silently appearing in the dataset.

**Why it mattered.** XGBoost handles missing values internally, so the model trained without complaining. But the live pipeline downstream wasn't `NaN`-safe and crashed at runtime hours later.

**Fix.** Treat one-packet flows as a separate case. Either set the derived rate to 0 explicitly or drop the flow before export. Lesson: a feature that *can* divide by zero will, eventually, on real traffic.

---

## Step 6 — PySpark vs Pandas: when "just use Pandas" stops working

**Problem.** CICIDS2017 is ~225k labeled flows after cleaning, but the raw daily CSVs are several gigabytes. Loading them into Pandas pinned my laptop's memory and made every operation feel like a coffee break.

**Fix.** Switched to PySpark with lazy evaluation and Parquet output. The mental shift was: stop thinking "load the file, then operate on it" and start thinking "describe the operation, then let Spark plan the execution."

**Analogy that finally made it click.** Pandas is one person reading a thousand books in order. PySpark is eight friends each reading 125 books in parallel and reporting back. Lazy evaluation means none of them open a book until you actually ask a question.

**Concrete lesson.** Parquet is not just "smaller CSV." It's columnar, so when the query only needs 10 of 78 columns, only those columns are read off disk. That's where the speedup actually comes from.

---

## Step 7 — XGBoost: why 100% F1 is a warning, not a victory

**Problem.** First training run on CICIDS2017 returned an F1 of 1.0 on the test split. My instinct was to celebrate. The right instinct was to be suspicious.

**Why.** Two reasons. First, CICIDS2017 is a lab dataset with clean labels and a controlled environment — unlike anything you'd see in the wild. Second, my initial split was random. With a random split, flows from the same attack burst end up in both train and test, so the model is effectively memorizing rather than generalizing.

**Fix.** Switched to a time-ordered split — train on the earlier portion, test on the later portion. Performance dropped to a more honest range. Also added `scale_pos_weight` to handle class imbalance because attack classes are minority categories.

**Lesson.** A perfect score on a public dataset means you split it wrong, not that you built a perfect model. The interview-honest version of this story is: "F1 was near-perfect on the lab split — which I now read as a sign of dataset cleanliness, not model quality."

---

## Step 8 — Kafka: the offset gotcha

**Problem.** Started a fresh consumer and saw no messages, despite the producer running fine. Restarted everything. Still nothing.

**Cause.** `auto_offset_reset` defaults to `latest` in `kafka-python`. The consumer was waiting for *new* messages produced after it started, ignoring everything already in the topic.

**Fix.** Setting `auto_offset_reset='earliest'` for development, `'latest'` for production. The mental model: a Kafka topic is a WhatsApp group with 7-day message retention; a new consumer can either read from the beginning or just join the conversation now.

**Lesson.** Defaults are decisions someone made for a different use case than yours. Always read what the defaults are.

---

## Step 10 — Live capture: three subtle bugs that all bit me

This step had the highest density of "wait, why isn't this working?" moments in the whole project.

**Bug 1 — Microsecond mismatch.** The CICIDS2017 schema uses microseconds for `Flow Duration`. My live extractor was emitting seconds. The model received durations that were six orders of magnitude smaller than what it had been trained on, so every flow looked instantaneous and most predictions collapsed to a single class.

*Fix.* Multiply by 1,000,000 at export time. Sounds trivial; took an hour of staring at JSON to find.

**Bug 2 — The pipeline detecting itself.** As soon as the consumer started, it began producing alerts. Looking at the source IPs, they were all my own machine, talking to Kafka on port 9092. The capture was sniffing Kafka's own traffic and feeding it back into the pipeline.

*Fix.* Filter Kafka's own port at the extractor level: `if dport == 9092: return`. Lesson: any sniffer running on the same host as the message bus needs an explicit exclusion or you will detect yourself forever.

**Bug 3 — `expanduser("~")` returning `/root` under sudo.** Scapy needs root for raw sockets, so the extractor runs under `sudo`. Inside `sudo`, `os.path.expanduser("~")` resolves to `/root`, not `/home/lowkey`. All my model and config paths broke.

*Fix.* Hardcode `/home/lowkey/` in scripts that run as root. Less elegant, but unambiguous. Lesson: home-directory expansion is environment-dependent in ways that surprise you only after you've shipped.

---

## Step 12 — SOAR: making the audit log actually trustworthy

**Problem.** First implementation kept the file open with a long-lived handle. After a crash test (Ctrl+C mid-write), the last few entries were gone. An audit log that loses entries is worse than no audit log because it lies about what happened.

**Fix.** Open the file, write the line with `flush()` and `os.fsync()`, close. Append-only mode. One write per alert. A bit slower but every accepted entry is durable.

**Bonus fix — recover from the log on startup.** Instead of holding the blocked-IP set in memory and losing it on restart, the SOAR engine now rebuilds the iptables block list by replaying `audit.log` at startup. The log is the source of truth; memory is just a cache. Same pattern as event sourcing.

---

## Step 13 — Grafana + Loki: the parsing pipeline I didn't understand

This step had three "why is the dashboard empty?" moments worth remembering.

**Promtail byte offsets.** When testing, I deleted `audit.log` and recreated it. Promtail kept saying it had nothing new to ship. Reason: Promtail tracks position by byte offset per file path. When I recreated the file, Promtail thought it was the same file and skipped past lines that were "already shipped." Solution: stop Promtail, delete its position file, restart.

**`| json` vs Extract Fields.** Loki's `| json` filter parses log lines into labels in the query, but Grafana's geomap panel needs values to come in as proper *fields*, not labels. The dots on the world map only appeared after I added a separate "Extract fields" transformation in Grafana on top of the LogQL query. The two-step nature was non-obvious from the docs.

**`-v` and bind mounts.** I tried to wipe Loki's state with `docker compose down -v`. Did nothing. Reason: `-v` only deletes named Docker volumes, not bind mounts. My Loki data was on a bind mount. Had to `rm -rf` the host directory directly.

**Meta-lesson.** Loki + Promtail + Grafana is three independent programs talking to each other. When the dashboard is empty, the question "where did the data stop?" has three possible answers and you have to check each.

---

## Step 14 — GeoIP: flat JSON or no map

**Problem.** My first version of the GeoIP enrichment produced a nested structure: `{"geo": {"city": "...", "lat": ..., "lon": ...}}`. Loki's `| json` parser refused to expose the inner fields as labels. The world map stayed empty.

**Fix.** Flatten the structure at write time: `geo_city`, `geo_lat`, `geo_lon`. Same data, different shape. Lesson: when you have downstream parsers you don't control, design the schema to match their expectations, not your own aesthetics.

---

## Step 15 — AbuseIPDB: defining "fail closed"

**Design question.** What should happen when AbuseIPDB is down or rate-limited?

**Wrong answer.** Default to "no abuse data → IP looks fine → don't escalate." This treats unreachable third-party services as evidence of innocence. An attacker can simply choose IPs the community hasn't reported yet.

**Right answer (Approach B).** AbuseIPDB can only *upgrade* the tier, never *downgrade* it. Missing data leaves the ML decision unchanged. When the API is unreachable, we keep the original tier and log the failure — fail closed.

**The interview line.** Asymmetric risk. Same logic banks use for fraud detection: a false negative is worse than a false positive, so the system tilts toward suspicion when context is missing.

---

## Step 16 — BGP: the dependency hell that taught me how to read autotools errors

This is the longest story and the most useful one for interviews.

**Problem.** I needed `libbgpstream` to consume the RouteViews live BGP feed. The official CAIDA package repository for Ubuntu didn't have a build for `noble` (24.04) — `apt` returned 404 for every package URL.

**First instinct (wrong).** Add the focal (22.04) repo and pin the package. Tried it. Half the dependencies installed; `libwandio` failed with library version mismatches against noble's `libc`. Cascading dependency hell.

**Second instinct (right).** Build from source.

What I had to learn on the way:

1. **Autotools, not CMake.** `libbgpstream` uses the autoconf / automake / libtool toolchain. The build incantation is `./autogen.sh && ./configure && make && sudo make install` — different from the `cmake / make` pattern I was used to.
2. **`libwandio` is a separate prerequisite** with its own build, also from CAIDA's Wand repo. I had to chain two source builds before getting to the BGPstream build.
3. **`librdkafka` was already on the system** from the Kafka work in Step 8, so BGPstream's optional Kafka transport was compiled in automatically — a small unexpected win.
4. **`sudo ldconfig`** is what tells the dynamic linker that the new libraries exist. Forgetting this gave me hours of "library not found" errors at runtime even though the .so files were physically present in `/usr/local/lib`.

**Sanity check.** First confirmed install with the C library, then installed `pybgpstream` separately and ran:

```python
import pybgpstream
print("BGPstream ready.")
```

When the import succeeded I connected to the `routeviews-stream` project and the first live message arrived: `prefix=194.143.156.0/23, origin AS=34701, type=A`. That single line of output was probably the single most rewarding moment in the project.

**Side note — the "scary" Kafka warnings.** Once the live stream started, the BGPstream client logged repeated `rdkafka` timeout warnings against `128.223.51.38:9092`. Initially I assumed something was wrong with my Kafka. It wasn't. That IP is RouteViews' own internal Kafka cluster and the warnings are just BGPstream's chattier transports negotiating. The actual feed worked fine. Lesson: not all warnings are problems, but you have to read every one carefully enough to be sure.

**Why this story matters.** Most of NetSentinel's pieces are well-trodden — Kafka tutorials and XGBoost tutorials are everywhere. But getting `libbgpstream` running on Ubuntu 24.04 is genuinely off the beaten path. The skill it built — reading `./configure` errors, understanding the difference between a build failure and a link failure, knowing when to back out and when to push through — is the kind of thing that doesn't come from following a guide.

---

## Recurring meta-lessons

- **Defaults are decisions made for someone else's use case.** Read every default. (Kafka offsets, `expanduser`, `auto_offset_reset`, Promtail position files.)
- **Schema design is downstream-driven.** If a parser five steps later needs flat keys, write flat keys at the source. (GeoIP fields, log line formats.)
- **A perfect score is a bug, not a result.** Especially on public benchmarks. (XGBoost on CICIDS2017.)
- **Append-only logs are not free.** They require explicit `fsync` and a recovery story to actually be append-only in the engineering sense, not just the file-mode sense. (SOAR audit log.)
- **When something feeds into itself, you'll see it in the data first, not the code.** (Pipeline detecting Kafka traffic.)
- **Source builds aren't scary; they're just a different toolchain.** (libbgpstream on Ubuntu 24.04.)

---

## What's still on the to-do list

- Verify BGP detection logic end-to-end against the live feed (currently simulation-tested only).
- Cross-dataset evaluation: train on CICIDS2017, test on CIC-IDS2018 or UNSW-NB15. The honest generalization gap is the number that matters.
- Replay a known historical BGP incident through the detector — Pakistan Telecom 2008 or AS7007 1997 — using archived RIB dumps. If the system fires on a real-world hijack, that's a story worth telling.
