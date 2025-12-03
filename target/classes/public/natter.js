
window.addEventListener("load",function(e){

    document.getElementById("createSpace").addEventListener('submit',processSubmit)


})

function processSubmit(e){

    e.preventDefault()
    const spaceName=document.getElementById("spaceName").value
    const owner=document.getElementById("owner").value
    createSpace(spaceName,owner)
    return false

}

const apiUrl='https://localhost:4567'

function createSpace(name,owner){

    const data={name:name,owner:owner}
    fetch(apiUrl+'/spaces',{method:"POST",credentials:"include",body:JSON.stringify(data),headers:{"Content-Type":"application/json"}}).then(res=>{

        if(res.ok){
            return rep.json()
        }
        else{
            throw Error(res.statusText)
        }

    }).then(json=>console.log("Create space:",json.name,json.uri))
    .catch(err=>console.log(err))


}