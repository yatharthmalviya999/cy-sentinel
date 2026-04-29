#!/bin/bash
# Start CyberSentinel Real-Time Threat Intelligence Server

echo "🛡️  CyberSentinel Real-Time Threat Map Server"
echo "=================================================="
echo ""

# Check if venv exists
if [ ! -d "venv" ]; then
    echo "❌ Virtual environment not found. Please run setup first."
    exit 1
fi

# Activate virtual environment
source venv/bin/activate

# Check if required packages are installed
python3 -c "import flask_socketio" 2>/dev/null || {
    echo "⚠️  Installing required packages..."
    pip install flask-socketio apscheduler geoip2 aiohttp requests --quiet
}

echo "📡 Starting WebSocket Server on port 5051..."
echo "   Endpoint: ws://localhost:5051"
echo "   Press Ctrl+C to stop"
echo ""

python3 api/realtime_server.py
