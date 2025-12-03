package com.gari.token;

import spark.Request;

import javax.crypto.Mac;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.Optional;

public class HmacTokenStore implements TokenStore{

    private final Key key;
    private final TokenStore delegate;

    public HmacTokenStore(Key key, TokenStore delegate) {
        this.key = key;
        this.delegate = delegate;
    }


    @Override
    public String create(Request request, Token token) {

        var tokenId=delegate.create(request,token);
        var tag=hmac(tokenId);
        return tokenId.concat(".").concat(Base64.getEncoder().encodeToString(tag));
    }

    @Override
    public Optional<Token> read(Request request, String tokenId) {

        var index=tokenId.lastIndexOf(".");
        if(index==-1){
            return Optional.empty();
        }
        var realTokenId=tokenId.substring(0,index);
        var tag=Base64.getDecoder().decode(tokenId.substring(index+1));
        var computed=hmac(realTokenId);
        if(!MessageDigest.isEqual(tag,computed)){
            return Optional.empty();
        }
        return delegate.read(request,realTokenId);

    }

    @Override
    public void revoke(Request request, String tokenId) {

    }

    private byte[] hmac(String tokenId){
        try{
            var mc=Mac.getInstance(key.getAlgorithm());
            mc.init(key);
            return mc.doFinal(tokenId.getBytes(StandardCharsets.UTF_8));
        } catch (InvalidKeyException | NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
    }
}
