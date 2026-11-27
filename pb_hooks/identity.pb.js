// Only `serve` handles requests and needs the signer daemon's JWKS. CLI commands
// (migrate, superuser upsert) bootstrap too but run before the daemon starts.
onBootstrap(e=>{e.next();if($os.args.slice(1).includes('serve'))require(`${__hooks}/identity.js`).warmKeys(e.app);});
routerAdd('POST','/api/identity/login/start',e=>require(`${__hooks}/identity.js`).start(e),$apis.bodyLimit(4096));
routerAdd('POST','/api/identity/login/approve',e=>require(`${__hooks}/identity.js`).approve(e),$apis.requireAuth('users'),$apis.bodyLimit(4096));
routerAdd('POST','/api/identity/login/redeem',e=>require(`${__hooks}/identity.js`).redeem(e),$apis.bodyLimit(4096));
routerAdd('POST','/api/identity/session',e=>require(`${__hooks}/identity.js`).session(e),$apis.bodyLimit(4096));
routerAdd('POST','/api/identity/assertion',e=>require(`${__hooks}/identity.js`).assertion(e),$apis.bodyLimit(4096));
routerAdd('POST','/api/identity/logout',e=>require(`${__hooks}/identity.js`).logout(e),$apis.bodyLimit(4096));
routerAdd('GET','/.well-known/jwks.json',e=>require(`${__hooks}/identity.js`).jwks(e));
routerAdd('GET','/l/{request}',e=>require(`${__hooks}/identity.js`).page(e));
// Purge expired protocol records without retaining login codes or session hashes.
cronAdd('identity-expiry','17 * * * *',()=>{
 for(const collection of ['identity_requests','identity_sessions']){
  $app.db().newQuery('DELETE FROM '+collection+' WHERE expires < {:cutoff}').bind({cutoff:Math.floor(Date.now()/1000)-86400}).execute();
 }
});

routerAdd('GET','/login.js',e=>e.blob(200,'text/javascript',toBytes($os.readFile(__hooks+'/../pb_public/login.js'))));
routerAdd('GET','/login.css',e=>e.blob(200,'text/css',toBytes($os.readFile(__hooks+'/../pb_public/login.css'))));
routerAdd('GET','/pocketbase.es.mjs',e=>e.blob(200,'text/javascript',toBytes($os.readFile(__hooks+'/../pb_public/pocketbase.es.mjs'))));
