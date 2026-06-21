#!/bin/bash

echo "🚀 Starting ShieldScan..."

# Setup virtual environment if not exists
if [ ! -d "backend/venv" ]; then
  echo "🔧 Creating virtual environment..."
  cd backend
  python3 -m venv venv
  source venv/bin/activate
  pip install -r requirements.txt
  cd ..
  echo "✅ Dependencies installed."
fi

echo "🌐 Starting servers..."

# Start Backend in background
cd backend
source venv/bin/activate
uvicorn main:app --reload --port 8000 &
BACKEND_PID=$!

cd ..

echo "✅ Backend started on http://localhost:8000"
echo "✅ Frontend will start on http://localhost:3000"
echo ""
echo "📱 Open your browser → http://localhost:3000"
echo "Press Ctrl+C to stop"

# Start Frontend
cd frontend
python3 -m http.server 3000 &
FRONTEND_PID=$!

# Cleanup on exit
trap "kill $BACKEND_PID $FRONTEND_PID 2>/dev/null" EXIT
wait