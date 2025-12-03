const apiUrl = "https://localhost:4567"

function login(username, password) {
    fetch(apiUrl + "/sessions",{
        method: "POST",
        credentials:"include",
        body:JSON.stringify({username:username,password:password}),
        headers: {"Content-Type": "application/json"}
    })
        .then(res => {
            if (res.ok) {
                res.json().then(j => {
                    document.cookie = 'csrfToken=' + j.token + ';Secure;SameSite=strict';
                    window.location.replace('/natter.html')
                })
            }
        }).catch(err => {
        console.error(err)
    })
}

window.addEventListener("load", function (e) {
    document.getElementById("login").addEventListener("submit", processSubmit)
})

function processSubmit(e) {
    e.preventDefault()
    let username = document.getElementById("username").value
    let password = document.getElementById("password").value
    login(username, password)
    return false
}

