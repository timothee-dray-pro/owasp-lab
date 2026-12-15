-- Demo data. All people are fictional, all passwords are documented weak lab
-- passwords (see README.md, section "Comptes de démonstration").
-- bcrypt hashes are pre-computed so that every init produces identical rows.

INSERT INTO users (id, username, role, email, password_md5, password_bcrypt) VALUES
 (1, 'admin', 'admin', 'admin@lab.local', '9a618248b64db62d15b300a07b00580b',
  '$2b$12$AttdHZ140dZuXnzx7aXXOObCp773fXrgyTYyDItfm3oARI77TrfFy'),
 (2, 'alice', 'user', 'alice@lab.local', '0571749e2ac330a7455809c6b0e7af90',
  '$2b$12$LMuYf0GpaXSUEcDCH8Tg1eqOzV1hx6tcyWV/G.L7jd6IEGJRJSgmy'),
 (3, 'bob', 'user', 'bob@lab.local', '8621ffdbc5698829397d97767ac13db3',
  '$2b$12$hAVrzys3mAainu/aJG2es.E093dqAKXPqM3Qf8SzXUC43DE286S1.'),
 (4, 'dave', 'user', 'dave@lab.local', '0571749e2ac330a7455809c6b0e7af90',
  '$2b$12$rx7cx0SuGh0K9kx/T/VIu.NUJV1k8EvEltRcU2emO9xsEb05lytp.');
SELECT setval('users_id_seq', 4);

INSERT INTO profiles (user_id, full_name, phone, notes) VALUES
 (1, 'Admin Lab', '+33 0 00 00 00 01', 'Compte administrateur du lab'),
 (2, 'Alice Martin (fictive)', '+33 0 00 00 00 02', 'Note privée d''Alice'),
 (3, 'Bob Durand (fictif)', '+33 0 00 00 00 03', 'Note privée de Bob : code coffre 0000'),
 (4, 'Dave Petit (fictif)', '+33 0 00 00 00 04', 'Note privée de Dave');

INSERT INTO products (id, name, price, description) VALUES
 (1, 'Clavier mécanique', 89.90, 'Switches tactiles'),
 (2, 'Souris ergonomique', 49.00, 'Sans fil'),
 (3, 'Écran 27 pouces', 279.00, 'IPS 1440p'),
 (4, 'Clé de sécurité FIDO2', 55.00, 'Authentification forte'),
 (5, 'Câble USB-C', 12.50, '1 mètre');
SELECT setval('products_id_seq', 5);
