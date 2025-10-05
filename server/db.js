const mysql = require('mysql2/promise');

const db = mysql.createPool({
  host: 'localhost',
  user: 'root',
  password: '',
  database:'angular_proj'
});
console.log(db.host,db.user,db.database);


module.exports = db;
