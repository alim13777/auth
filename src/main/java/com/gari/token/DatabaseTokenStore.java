package com.gari.token;

import org.dalesbred.Database;
import org.json.JSONObject;
import spark.Request;

import java.security.SecureRandom;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Base64;
import java.util.Optional;

public class DatabaseTokenStore implements SecuredTokenStore{

    private final Database database;
    private final SecureRandom random;

    public DatabaseTokenStore(Database database) {
        this.database = database;
        this.random=new SecureRandom();
    }

    @Override
    public String create(Request request, Token token) {

        var tokenId=randomId();
        var json=new JSONObject(token.getAttributes()).toString();
        var username=token.getUsername();
        var expiry=token.getExpiry();
        database.update("INSERT INTO tokens(token_id,username,expiry,attributes) values(?,?,?,?)",tokenId,username,expiry,json);
        return tokenId;

    }

    @Override
    public Optional<Token> read(Request request, String tokenId) {
        return database.findOptional(this::readToken,"select * from tokens where token_id=?",tokenId);
    }

    public Token readToken(ResultSet resultSet) throws SQLException {
        return new Token(resultSet.getString(2),resultSet.getTimestamp(3).toInstant());
    }

    @Override
    public void revoke(Request request, String tokenId) {
        database.update("delete from tokens where token_id=?",tokenId);
    }

    private String randomId(){

        var by=new byte[20];
        random.nextBytes(by);
        return Base64.getEncoder().encodeToString(by);

    }
}
