Capture and upload: accept PCAP files and live captures, then stored  them in an uploads folder and the database.

Break traffic into flows: read packets and group them into flows with timing details, then saved those flows in the database for fast lookup.

Detect Tor traffic: used a small machine learning model to mark Tor vs non‑Tor; if the ML package isn’t available, used a simple rule‑based check so detection still works.

Find the likely exit: used time patterns in the flow to compare against exit nodes and picked the closest match; when data is thin, used a sensible fallback (a strong, well‑seen exit).

Reconstruct the path: used the chosen exit and estimated middle/guard nodes to build a probable route and calculated a confidence score that explains how strong the match is.

Use side signals: looked at extra non‑Tor packets (like DHCP and ARP) to guess device/OS fingerprints and added that evidence to the confidence when it helped.

Batch analysis speed‑up: used a “Fast mode” that trims extra steps, limits heavy work, and runs multiple analyses at once to finish faster on many flows.

Store and cache data: used an async database for quick, safe writes during batch work; used a cache to remember relay lists and map data to avoid repeating slow queries.

User interface: used React for pages that list flows, show results, and display a Tor map; used charts for confidence; used a map with zoom and spacing controls to make large relay sets readable; fast mode reduces the amount of work the UI does.

Reporting: used a PDF generator to create a result report when needed.

Live traffic: used a capture service to record traffic directly when no PCAP is provided.

Maintenance and safety: used audit logs to track requests, kept secrets out of logs, and added cleanup scripts to remove old logs or PCAPs and keep the project tidy.
