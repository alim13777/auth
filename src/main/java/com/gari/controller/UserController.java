package com.gari.controller;

import com.lambdaworks.crypto.SCryptUtil;
import org.dalesbred.Database;
import org.json.JSONObject;
import spark.Filter;
import spark.Request;
import spark.Response;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static spark.Spark.halt;

public class UserController {

    private static final String USERNAME_PATTERN="[a-zA-z][a-zA-z0-9]{1,29}";

    private final Database database;

    public UserController(Database database){
        this.database=database;
    }


    public JSONObject createUser(Request req, Response response){

        var obj=new JSONObject(req.body());
        var username=obj.getString("username");
        var password=obj.getString("password");

        if(!username.matches(USERNAME_PATTERN)){
            throw new IllegalArgumentException("the username is not valid");
        }

        if(username.length()>30){
            throw new IllegalArgumentException("the username should be less than 30 characters");
        }

        if(password.length()<8){
            throw new IllegalArgumentException("the password should more than 8 characters");
        }

        var hash= SCryptUtil.scrypt(password,32768,8,1);

        database.update("INSERT INTO users(user_id,password) values(?,?)",username,hash);

        response.status(201);
        response.header("Location","/users/"+username);
        return new JSONObject().put("username",username);

    }

    public void authenticate(Request request,Response response){

        var header=request.headers("Authorization");
        if(header==null || !header.startsWith("Basic ")){
            return;
        }

        var offset="Basic ".length();

        var credentials=new String(Base64.getDecoder().decode(header.substring(offset)), StandardCharsets.UTF_8);

        var components=credentials.split(":",2);
        if(components.length!=2){
            throw new IllegalArgumentException("invalid auth header");
        }

        var username=components[0];
        var password=components[1];

        if(!username.matches(USERNAME_PATTERN)){
            throw new IllegalArgumentException("invalid username");
        }

        var hash=database.findOptional(String.class,"select password from users where user_id=?",username);
        if(hash.isPresent() && SCryptUtil.check(password,hash.get())){
            request.attribute("subject",username);
        }

    }


    public void requireAuthentication(Request request,Response response){
        if(request.attribute("subject")==null){
            halt(401);
        }
    }

    public Filter requirePermission(String method, String permission){
        return (req,res)->{
            if(!method.equals(req.requestMethod())){
                return;
            }
            requireAuthentication(req,res);
            var spaceId=req.queryParams("space_id");
            if(spaceId==null){
                halt(403);
            }
            var space=Long.parseLong(spaceId);
            var username=(String)req.attribute("subject");
            var perms=database.findOptional(String.class,"select perms from permissions where space_id=? and user_id=?",space,username).orElse("");
            if(!perms.contains(permission)){
                halt(403);
            }
        };
    }

}
