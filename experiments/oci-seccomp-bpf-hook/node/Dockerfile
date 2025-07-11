FROM node:18-alpine

# Crea directory app
WORKDIR /usr/src/app

# Copia i file
COPY ./content/package*.json ./
RUN npm install
COPY ./content/app.js .

# Espone la porta
EXPOSE 3000

# Comando di avvio
CMD [ "node", "app.js" ]

