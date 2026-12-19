docker build -t truebad0ur/ssh-honeypot:latest ./app
docker run -d --name ssh-honeypot --restart unless-stopped \
  -p 22:2222 \
  -v "$(pwd)/app/db:/project/db" \
  -v "$(pwd)/app/keys:/project/keys" \
  truebad0ur/ssh-honeypot:latest
#litecli
