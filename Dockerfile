FROM node:20-alpine
WORKDIR /app
COPY package.json server.js ./
COPY public ./public
VOLUME ["/app/data"]
ENV PORT=3000 DATA_FILE=/app/data/data.json
EXPOSE 3000
CMD ["node", "server.js"]
