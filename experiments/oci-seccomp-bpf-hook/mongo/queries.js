// Seleziona tutti gli utenti
print("Tutti gli utenti:");
printjson(db.users.find().toArray());

// Inserisci un nuovo utente
print("Inserimento di un nuovo utente:");
db.users.insertOne({
  name: "Eve",
  email: "eve@example.com"
});

// Verifica l'inserimento
print("Utenti dopo l'inserimento:");
printjson(db.users.find().toArray());

