db = db.getSiblingDB('mydb'); // accede o crea il DB "mydb"

db.createCollection('users');

db.users.insertMany([
  { name: "Alice", email: "alice@example.com" },
  { name: "Bob", email: "bob@example.com" },
  { name: "Charlie", email: "charlie@example.com" }
]);

print("Database inizializzato con utenti.");

