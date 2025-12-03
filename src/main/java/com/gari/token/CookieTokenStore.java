package com.gari.token;

import spark.Request;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.Optional;

public class CookieTokenStore implements SecuredTokenStore {


    @Override
    public String create(Request request, Token token) {

        var session=request.session(false);
        if(session!=null){
            session.invalidate();
        }
        session=request.session(true);
        session.attribute("username",token.getUsername());
        session.attribute("expiry",token.getExpiry());
        session.attribute("attrs",token.getAttributes());
        try {
            return Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(session.id().getBytes(StandardCharsets.UTF_8)));
        }
        catch (NoSuchAlgorithmException e){
            throw new IllegalStateException();
        }


    }

    @Override
    public Optional<Token> read(Request request, String tokenId) {

        var session=request.session(false);
        if(session==null){
            return Optional.empty();
        }
        byte[] computed;
        var provided=Base64.getDecoder().decode(tokenId.getBytes());
        try {
             computed=MessageDigest.getInstance("SHA-256").digest(session.id().getBytes(StandardCharsets.UTF_8));
        }
        catch (NoSuchAlgorithmException e){
            throw new IllegalStateException();
        }
        if(!MessageDigest.isEqual(provided,computed)){
            return Optional.empty();
        }

        var token=new Token(session.attribute("username"),session.attribute("expiry"));
        token.getAttributes().putAll(session.attribute("attrs"));
        return Optional.of(token);

    }

    @Override
    public void revoke(Request request,String tokenId) {

        var session=request.session(false);
        if(session!=null){
            session.invalidate();
        }

    }
}
