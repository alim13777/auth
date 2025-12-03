package com.gari.token;

import spark.Request;

import java.security.NoSuchAlgorithmException;
import java.util.Optional;

public interface TokenStore {


    String create(Request request, Token token) ;

    Optional<Token> read(Request request, String tokenId);

    void revoke(Request request,String tokenId);
}
