package com.gari.token;

import org.json.JSONObject;
import spark.Request;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Optional;

public class JsonTokenStore implements TokenStore{


    @Override
    public String create(Request request, Token token) {

        var json=new JSONObject();
        json.put("sub",token.getUsername());
        json.put("exp",token.getExpiry().getEpochSecond());
        var attr=new JSONObject();
        for(String k:token.getAttributes().keySet()){
            attr.put(k,token.getAttributes().get(k));
        }
        json.put("attr",attr);
        return Base64.getEncoder().encodeToString(json.toString().getBytes(StandardCharsets.UTF_8));
    }

    @Override
    public Optional<Token> read(Request request, String tokenId) {

        var json=Base64.getDecoder().decode(tokenId);
        var obj=new JSONObject(new String(json,StandardCharsets.UTF_8));
        var username=obj.getString("sub");
        var exp= Instant.ofEpochSecond(obj.getLong("exp"));
        var attrs=obj.getJSONObject("attr");
        var token=new Token(username,exp);
        for(String k:attrs.keySet()){
            token.getAttributes().put(k,(String)attrs.get(k));
        }
        return Optional.of(token);

    }

    @Override
    public void revoke(Request request, String tokenId) {

    }
}
