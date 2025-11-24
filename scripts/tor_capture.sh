#!/bin/bash

# ======================================
# ULTIMATE TOR TRAFFIC GENERATOR (9050)
# Creates massive, realistic Tor traffic
# ======================================

OUTFILE="tor_traffic_$(date +%Y%m%d_%H%M%S).pcap"
IFACE=$(ip route | grep default | awk '{print $5}')

echo "[+] Interface: $IFACE"
echo "[+] Output PCAP: $OUTFILE"

# Check Tor
if ! ss -tulnp | grep -q "127.0.0.1:9050"; then
    echo "[!] Tor SOCKS5 (9050) not found. Start Tor daemon."
    exit 1
fi

echo "[+] Tor SOCKS5 detected on 127.0.0.1:9050"

# Start tcpdump
sudo tcpdump -i $IFACE -w $OUTFILE &
TCP_PID=$!

# Optional: Start Zeek too
ZEek_ENABLED=true
if [ "$ZEek_ENABLED" = true ]; then
    sudo zeek -i $IFACE &
    ZEEK_PID=$!
fi

sleep 2

CURL="curl --socks5-hostname 127.0.0.1:9050 -A 'Mozilla/5.0' -s"

echo "[+] Starting TOR TRAFFIC FIREHOSE..."
echo "[+] Press CTRL+C anytime to stop."

# ---------------------------------
# Large lists of websites
# ---------------------------------

SITES=(
"https://wikipedia.org"
"https://reddit.com"
"https://proton.me"
"https://mozilla.org"
"https://kernel.org"
"https://news.ycombinator.com"
"https://unsplash.com"
"https://nytimes.com"
"https://bbc.com"
"https://cloudflare.com"
"https://archive.org"
"https://opensource.com"
"https://linux.org"
"https://arstechnica.com"
"https://www.debian.org"
"https://askubuntu.com"
"https://python.org"
"https://torproject.org"
"https://theguardian.com"
"https://mit.edu"
)

# Onion services (SAFE, PUBLIC ones)
ONIONS=(
"http://expyuzz4wqqyqhjn.onion"        # DuckDuckGo Search
"http://protonirockerxow.onion"        # ProtonMail onion
"http://facebookcorewwwi.onion"        # Facebook onion
"http://torprojectqbp4z.onion"         # Tor Project onion
)

# API endpoints
APIS=(
"https://api.github.com"
"https://ifconfig.me"
"https://jsonplaceholder.typicode.com/posts"
"https://random-data-api.com/api/v2/users"
"https://worldtimeapi.org/api/timezone/Etc/UTC"
)

# Files to download
FILES=(
"https://speed.hetzner.de/1MB.bin"
"https://speed.hetzner.de/10MB.bin"
"https://speed.hetzner.de/100MB.bin"
)

# ---------------------------------
# Randomizer helper
# ---------------------------------

random_item () {
    arr=("$@")
    index=$((RANDOM % ${#arr[@]}))
    echo "${arr[$index]}"
}

# ---------------------------------
# FIREHOSE LOOP — continuous traffic
# ---------------------------------

while true; do
    
    # Random website
    SITE=$(random_item "${SITES[@]}")
    echo "[+] Visiting: $SITE"
    $CURL "$SITE" >/dev/null
    
    # Random API
    API=$(random_item "${APIS[@]}")
    echo "[+] API call: $API"
    $CURL "$API" >/dev/null

    # Random onion
    ONION=$(random_item "${ONIONS[@]}")
    echo "[+] Accessing onion service: $ONION"
    $CURL "$ONION" >/dev/null

    # Search queries
    QLIST=("cyber security" "linux kernel" "packet timing" "python sockets" "zero trust" "devops pipelines" "machine learning datasets")
    Q=$(random_item "${QLIST[@]}")
    $CURL "https://duckduckgo.com/?q=$(echo $Q | sed 's/ /+/g')" >/dev/null
    echo "[+] Search: $Q"

    # File download
    FILE=$(random_item "${FILES[@]}")
    echo "[+] Downloading: $FILE"
    $CURL "$FILE" -o /tmp/download_$(date +%s).bin

    # Git clone through Tor
    echo "[+] Git clone over Tor..."
    git -c http.proxy="socks5h://127.0.0.1:9050" \
        -c https.proxy="socks5h://127.0.0.1:9050" \
        clone https://github.com/torproject/tor /tmp/tor_clone_$(date +%s) >/dev/null 2>&1

    # Random human-like pauses
    DELAY=$(( RANDOM % 5 + 1 ))
    echo "[+] Random sleep: $DELAY seconds"
    sleep $DELAY
done

# ---------------------------------
# Cleanup
# ---------------------------------

sudo kill $TCP_PID
if [ "$ZEek_ENABLED" = true ]; then
    sudo kill $ZEEK_PID
fi

echo "[+] Traffic capture completed."
echo "[+] PCAP saved as $OUTFILE"
