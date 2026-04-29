#!/bin/bash
# Start all CyberSentinel services

cd "$(dirname "$0")"

echo "🛡️  CyberSentinel — Starting All Services..."
echo "=================================================="
echo ""

# Kill existing processes on ports 5050 and 5051
for port in 5050 5051; do
    if lsof -ti:$port > /dev/null 2>&1; then
        echo "⚠️  Cleaning up port $port..."
        kill -9 $(lsof -ti:$port) 2>/dev/null
        sleep 1
    fi
done

# Activate virtual environment
source venv/bin/activate

echo "✅ Virtual environment activated"
echo ""

# Install required packages
python3 -c "import flask_socketio" 2>/dev/null || {
    echo "📦 Installing real-time server dependencies..."
    pip install flask-socketio apscheduler geoip2 aiohttp --quiet
}

python3 -c "import jwt; import bcrypt" 2>/dev/null || {
    echo "📦 Installing authentication dependencies..."
    pip install PyJWT bcrypt --quiet
}

echo ""
echo "Starting services:"
echo "  1. Flask API Server (port 5050)"
echo "  2. Real-Time Threat Server (port 5051)"
echo ""
echo "Dashboard available at: http://localhost:5050/dashboard"
echo "=================================================="
echo ""

# Start real-time server in background
echo "📡 Starting Real-Time Threat Server..."
python3 api/realtime_server.py &
REALTIME_PID=$!

# Wait a moment for real-time server to start
sleep 2

# Start Flask API (this will stay in foreground)
echo "🔥 Starting Flask API Server..."
echo ""
python3 api/app.py

# When Flask exits, kill the real-time server
echo ""
echo "Shutting down Real-Time Threat Server..."
kill $REALTIME_PID 2>/dev/null

echo "✅ All services stopped"
