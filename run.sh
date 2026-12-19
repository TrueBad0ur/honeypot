: "${VIEWER_USER:=admin}"
: "${VIEWER_PASSWORD:?Set VIEWER_PASSWORD before running}"
mkdir -p app/db app/keys app/logs
docker build -t truebad0ur/ssh-honeypot:latest ./app
docker run -d --name ssh-honeypot --restart unless-stopped \
  -p 22:2222 \
  -p 11434:11434 \
  -p 2375:2375 \
  -p 8080:8080 \
  -p 6443:6443 \
  -p 10250:10250 \
  -p 5:8443 \
  -v "$(pwd)/app/db:/project/db" \
  -v "$(pwd)/app/keys:/project/keys" \
  -v "$(pwd)/app/logs:/project/logs" \
  -e VIEWER_USER="$VIEWER_USER" \
  -e VIEWER_PASSWORD="$VIEWER_PASSWORD" \
  --log-driver json-file --log-opt max-size=10m --log-opt max-file=2 \
  truebad0ur/ssh-honeypot:latest
#litecli
