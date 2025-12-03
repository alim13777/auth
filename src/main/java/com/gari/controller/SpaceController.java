package com.gari.controller;

import org.dalesbred.Database;
import org.json.JSONObject;
import spark.Request;
import spark.Response;
import java.util.Map;

public class SpaceController {

    private final Database database;

    public SpaceController(Database database) {
        this.database = database;
    }

    public JSONObject createSpace(Request request, Response response) {

        var json = new JSONObject(request.body());
        var name =  json.getString("name");
        var owner = json.getString("owner");
        if (owner.length() > 30) {
            throw new IllegalArgumentException(owner);
        }

        if (!owner.matches("[a-zA-Z][a-zA-Z0-9]{1,29}")) {
            throw new IllegalArgumentException(owner);
        }

        if (name.length() > 255) {
            throw new IllegalArgumentException("the name is not valid");
        }

        return database.withTransaction(tx -> {
            var space_id = database.findUniqueLong("select nextval('space_id_seq')");
            database.update("INSERT INTO spaces(space_id,name,owner) values(?,?,?);", space_id, name, owner);
            database.update("INSERT INTO permissions(space_id,user_id,perms) values(?,?,?)",space_id,owner,"rwd");
            return new JSONObject(Map.of("space_id", space_id));
        });

    }

}
