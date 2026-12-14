-- Setup code ka hash (code khud yahan nahi hai)
INSERT INTO site_content (key, value) VALUES ('admin_setup_hash', '87873c3e087e5fa8c807ed45549370261b5e1d9103b9260f82169630b7d54062')
ON CONFLICT(key) DO UPDATE SET value = excluded.value;
