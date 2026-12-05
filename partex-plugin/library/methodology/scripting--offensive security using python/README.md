# Offensive Security Using Python Skill

## Short description

A pragmatic skill for writing, adapting, and reasoning about Python for authorized offensive security work. Covers network scanning and packet crafting, web vulnerability exploitation, cloud offensive security, security automation pipelines, custom tool design, threat detection, and incident response automation.

## Intent

This skill provides operational Python guidance for security professionals. The focus is on what to write and why — not on Python language basics or general programming tutorials. Every code pattern here is oriented toward a specific security task, with safety constraints and evidence collection built in from the start.

The skill is organized by domain. An agent using it should navigate to the relevant reference for the current task rather than reading everything linearly.

## Design principles

- **Authorized first**: every script pattern assumes explicit written authorization for the target. Scope validation belongs in the code, not just in the prompt.
- **Structured output over print statements**: all scripts produce JSON or structured records that can be piped, stored, and queried.
- **Evidence gates findings**: a script that prints "vulnerable" without capturing the request, response, and reproduction steps is not producing evidence — it is producing noise.
- **Rate-limiting is not optional**: any script that sends network requests has a rate limit built in. Unthrottled scanning against production is both unsafe and detectable.
- **Fail loudly at boundaries, recover gracefully within**: validate input at the entry point; handle individual target failures without aborting the whole run.
- **Human confirmation for destructive or containment actions**: automated IR scripts do not execute containment without an operator confirmation step.

## Inspiration and independent authorship

This is an independently written skill. The domain coverage was informed by the works listed below, which helped identify which Python security task areas deserve dedicated treatment. The code patterns, architecture guidance, library selection reasoning, and safety constraints in this skill were independently designed.

## Bibliography and acknowledgments

- *Offensive Security Using Python*. Packt Publishing. (Author names to be confirmed from the book's front matter.)
- Orhan Yıldırım and Goutama Bachtiar, *Agentic AI for Offensive Cybersecurity*. Packt Publishing, 2026. ISBN-13: 978-1-80611-447-4.
- Sunny Wear, *Burp Suite Cookbook*, 2nd ed. Packt Publishing, 2023. ISBN-13: 978-1-83508-107-5.
- Steve Campbell, *Bash Shell Scripting for Pentesters*. Packt Publishing, 2024. ISBN-13: 978-1-83588-082-1.
- Andrew Hoffman, *Web Application Security*, 2nd ed. O'Reilly Media, 2024. ISBN-13: 978-1-098-14393-0.
- Maurício Harley, *Pentesting APIs*. Packt Publishing, 2024. ISBN-13: 978-1-83763-316-6.

Readers should obtain the original books from their publishers or authorized distributors.

## Copyright and trademark notice

This repository does not contain source books, substantial excerpts, scans, or publisher assets. It is not a replacement for any book and is not presented as an official adaptation or derivative edition.

Book titles, author names, publisher names, and product names are used solely for attribution. Python, AWS, Azure, GCP, Scapy, Metasploit, and other referenced names are trademarks of their respective owners. This project is independent and is not affiliated with or endorsed by Packt Publishing, the cited authors, or any referenced tool vendor.
