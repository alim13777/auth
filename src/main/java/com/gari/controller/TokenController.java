package com.gari.controller;

import com.gari.token.SecuredTokenStore;
import com.gari.token.Token;
import com.gari.token.TokenStore;
import com.lambdaworks.crypto.SCryptUtil;
import org.dalesbred.Database;
import org.json.JSONObject;
import spark.Filter;
import spark.Request;
import spark.Response;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Set;

import static spark.Spark.halt;

public class TokenController {

    private final static String DEFAULT_SCOPES="create_space post_message read_message";
    private final Database database;
    private final TokenStore tokenStore;

    public TokenController(TokenStore tokenStore, Database database){
        this.tokenStore=tokenStore;
        this.database=database;
    }

    public JSONObject login(Request request, Response response){

        var json=new JSONObject(request.body());
        var username=json.getString("username");
        var password=json.getString("password");

        var pass=database.findOptional(String.class,"select password from users where user_id=?",username);
        if(pass.isEmpty()){
            throw new IllegalArgumentException();
        }
        var psw=pass.get();

        if(!SCryptUtil.check(password,psw)){
            throw new IllegalArgumentException();
        }
        var token=new Token(username, Instant.now().plus(10, ChronoUnit.MINUTES));
        var scope=request.queryParamOrDefault("scope",DEFAULT_SCOPES);
        token.getAttributes().put("scope",scope);
        var id=tokenStore.create(request,token);
        return new JSONObject().put("token",id);

    }

    public void authenticate(Request request,Response response){

        var tokenId=request.headers("Authorization");
        if(tokenId==null || !tokenId.startsWith("Bearer "))return;

        var tks=tokenId.substring(7);

        var token=tokenStore.read(request,tks);
        if(token.isEmpty()){
            return;
        }
        var tk=token.get();
        if(tk.getExpiry().isAfter(Instant.now())){
            request.attribute("subject",tk.getUsername());
            request.attribute("scope",tk.getAttributes().get("scope"));
        }
        else{
            response.header("WWW-Authentication","Bearer error='invalid_token' error_description='Expired'");
            halt(401);
        }

    }

    public void requireAuthentication(Request request,Response response){
        if(request.attribute("subject")==null){
            response.header("WWW-Authentication","Bearer'");
            halt(403);
        }
    }

    public JSONObject logout(Request request,Response response){

        var token=request.headers("Authorization");
        if(token==null || !token.startsWith("Bearer "))throw new IllegalArgumentException("mission token header");
        var tokenId=token.substring(7);
        tokenStore.revoke(request,tokenId);
        response.status(200);
        return new JSONObject();


    }

    public Filter requireScope(String method,String requiredScope){
        return (req,res)->{
            if(!req.requestMethod().equalsIgnoreCase(method)){
                return;
            }
            var scope=req.<String>attribute("scope");
            if(scope==null)return;
            if(!Set.of(scope.split(" ")).contains(requiredScope)){
                res.header("WWW-authentication","Bearer error='insufficient_scope'");
                halt(403);
            }
        };
    }
}
