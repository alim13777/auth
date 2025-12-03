CREATE  TABLE IF NOT EXISTS spaces (
    space_id INT PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    owner VARCHAR(30) NOT NULL
);

CREATE TABLE IF NOT EXISTS messages(
    message_id INT PRIMARY KEY,
    space_id INT NOT NULL REFERENCES spaces(space_id),
    author VARCHAR(30) NOT NULL,
    create_time TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    text VARCHAR(1024) NOT NULL
);

CREATE TABLE IF NOT EXISTS users(
   user_id VARCHAR(30) PRIMARY KEY,
   password VARCHAR(255) NOT NULL
);

CREATE TABLE IF NOT EXISTS permissions(
    space_id INT NOT NULL REFERENCES spaces(space_id),
    user_id VARCHAR(30) NOT NULL REFERENCES users(user_id),
    perms VARCHAR(3) NOT NULL,
    PRIMARY KEY(space_id,user_id)
);

CREATE TABLE IF NOT EXISTS tokens(
    token_id VARCHAR(100) PRIMARY KEY,
    username VARCHAR(30) NOT NULL,
    expiry TIMESTAMP NOT NULL,
    attributes VARCHAR(4095) NOT NULL
);

CREATE SEQUENCE IF NOT EXISTS space_id_seq;
CREATE SEQUENCE IF NOT EXISTS message_id_seq;
