#!/bin/bash
# ─────────────────────────────────────────────────────────
# CyberSentinel — One-click API Launcher
# Run this script to start the Flask API server.
# Usage: ./start.sh
# ─────────────────────────────────────────────────────────

cd "$(dirname "$0")"

echo ""
echo "🛡️  CyberSentinel — Starting API Server..."
echo ""

# Check if port 5050 is already in use
if lsof -ti:5050 > /dev/null 2>&1; then
    echo "⚠️  Port 5050 is already in use. Killing existing process..."
    kill -9 $(lsof -ti:5050) 2>/dev/null
    sleep 1
fi

echo "💡 For real-time threat map, also run: ./start_realtime.sh"
echo ""

# Start the Flask API
python3 api/app.py
