package com.ikar.assistant.security

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.work.*
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyStore
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Isolated ThreatFox IOC database. Only metadata is stored; no malware samples. */
object ThreatFoxStore {
 data class Ioc(val id:String,val value:String,val type:String,val threat:String?,val malware:String?,val confidence:Int,val firstSeen:String?,val lastSeen:String?,val reference:String?,val tags:List<String>)
 private data class StoredIoc(
  val value:String,val type:String,val threat:String?,val malware:String?,val confidence:Int,
  val firstSeen:String?,val lastSeen:String?,val reference:String?,val tags:String
 )
 private const val PREF="ikar_threatfox"
 private const val ALIAS="ikar_threatfox_key_v1"
 @Volatile private var helper:Db?=null
 private class Db(c:Context):SQLiteOpenHelper(c.applicationContext,"ikar_threatfox_iocs.db",null,1){
  override fun onCreate(d:SQLiteDatabase){
   d.execSQL("CREATE TABLE iocs(id TEXT PRIMARY KEY,value TEXT NOT NULL,ioc_type TEXT NOT NULL,threat TEXT,malware TEXT,confidence INTEGER NOT NULL,first_seen TEXT,last_seen TEXT,reference TEXT,tags TEXT,expires_at INTEGER NOT NULL,updated_at INTEGER NOT NULL)")
   d.execSQL("CREATE INDEX idx_tf_value ON iocs(value)")
   d.execSQL("CREATE INDEX idx_tf_expiry ON iocs(expires_at)")
  }
  override fun onUpgrade(d:SQLiteDatabase,o:Int,n:Int)=Unit
 }
 private fun db(c:Context):SQLiteDatabase { val h=helper?:synchronized(this){helper?:Db(c).also{helper=it}};return h.writableDatabase }
 private fun secret():SecretKey {
  val ks=KeyStore.getInstance("AndroidKeyStore").apply{load(null)}
  (ks.getKey(ALIAS,null) as? SecretKey)?.let{return it}
  val g=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore")
  g.init(KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT).setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setRandomizedEncryptionRequired(true).build())
  return g.generateKey()
 }
 fun saveKey(c:Context,s:String){
  require(s.trim().length>=16)
  val x=Cipher.getInstance("AES/GCM/NoPadding");x.init(Cipher.ENCRYPT_MODE,secret())
  val b=x.iv+x.doFinal(s.trim().toByteArray(Charsets.UTF_8))
  c.getSharedPreferences(PREF,0).edit().putString("auth",Base64.encodeToString(b,Base64.NO_WRAP)).apply()
 }
 fun hasKey(c:Context)=c.getSharedPreferences(PREF,0).contains("auth")
 fun readKey(c:Context):String?{
  val raw=c.getSharedPreferences(PREF,0).getString("auth",null)?:return null
  return runCatching{val b=Base64.decode(raw,Base64.NO_WRAP);require(b.size>12);val x=Cipher.getInstance("AES/GCM/NoPadding");x.init(Cipher.DECRYPT_MODE,secret(),GCMParameterSpec(128,b.copyOfRange(0,12)));String(x.doFinal(b.copyOfRange(12,b.size)),Charsets.UTF_8)}.getOrNull()
 }
 fun merge(c:Context,items:List<Ioc>):Int{
  if(items.isEmpty())return 0
  val d=db(c);var added=0;d.beginTransaction()
  try{
   val now=System.currentTimeMillis()
   items.distinctBy{it.id}.forEach{v->
    if(v.id.isBlank()||v.id.length>64||v.value.isBlank()||v.value.length>2048||v.type.isBlank()||v.type.length>80)return@forEach
    val old=d.rawQuery("SELECT value,ioc_type,threat,malware,confidence,first_seen,last_seen,reference,tags FROM iocs WHERE id=?",arrayOf(v.id)).use{cur->
     if(!cur.moveToFirst())null else StoredIoc(
      cur.getString(0),cur.getString(1),cur.getString(2),cur.getString(3),cur.getInt(4),
      cur.getString(5),cur.getString(6),cur.getString(7),cur.getString(8).orEmpty()
     )
    }
    if(old==null)added++
    val first=v.firstSeen?.takeIf{it.isNotBlank()}?:old?.firstSeen
    val last=v.lastSeen?.takeIf{it.isNotBlank()}?:old?.lastSeen
    val newest=listOfNotNull(parseDate(first),parseDate(last)).maxOrNull()?:now
    val tags=(old?.tags.orEmpty().split('|','\u001f')+v.tags).map{it.trim()}.filter{it.isNotBlank()}.distinct().take(40)
    val row=ContentValues().apply{
     put("id",v.id);put("value",v.value);put("ioc_type",v.type)
     put("threat",v.threat?.takeIf{it.isNotBlank()}?:old?.threat)
     put("malware",v.malware?.takeIf{it.isNotBlank()}?:old?.malware)
     put("confidence",v.confidence.coerceIn(0,100));put("first_seen",first);put("last_seen",last)
     put("reference",v.reference?.takeIf{it.isNotBlank()}?:old?.reference)
     put("tags",tags.joinToString("|"));put("expires_at",newest+180L*24*60*60*1000)
     put("updated_at",now)
    }
    d.insertWithOnConflict("iocs",null,row,SQLiteDatabase.CONFLICT_REPLACE)
   }
   d.setTransactionSuccessful()
  }finally{d.endTransaction()}
  return added
 }
 private fun parseDate(s:String?):Long?=runCatching{
  val parser=java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss",java.util.Locale.US)
  parser.timeZone=java.util.TimeZone.getTimeZone("UTC")
  parser.parse(s?.replace(" UTC",""))?.time
 }.getOrNull()
 private fun countQuery(d:SQLiteDatabase,q:String,args:Array<String>?=null)=d.rawQuery(q,args).use{if(it.moveToFirst())it.getInt(0) else 0}
 fun count(c:Context)=countQuery(db(c),"SELECT COUNT(*) FROM iocs")
 fun activeCount(c:Context)=countQuery(db(c),"SELECT COUNT(*) FROM iocs WHERE expires_at > ?",arrayOf(System.currentTimeMillis().toString()))
 fun isKnownSha256(c:Context,hash:String,minConfidence:Int=70):Boolean{
  val normalized=hash.trim().lowercase()
  if(!normalized.matches(Regex("[a-f0-9]{64}")))return false
  return db(c).rawQuery("SELECT 1 FROM iocs WHERE lower(value)=? AND ioc_type IN ('sha256_hash','sha256') AND confidence>=? AND expires_at>? LIMIT 1",arrayOf(normalized,minConfidence.toString(),System.currentTimeMillis().toString())).use{it.moveToFirst()}
 }
 private fun normalizeDomain(raw:String):String?{
  val host=raw.trim().trimEnd('.').lowercase(java.util.Locale.ROOT)
  if(host.isBlank()||host.length>253||host.contains("://")||host.contains('/')||host.contains(':')||host.contains('*')||host.contains('@'))return null
  val ascii=runCatching{java.net.IDN.toASCII(host,java.net.IDN.USE_STD3_ASCII_RULES).lowercase(java.util.Locale.ROOT)}.getOrNull()?:return null
  if(ascii.split('.').any{it.isBlank()||it.length>63||!it.matches(Regex("[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"))})return null
  return ascii
 }
 fun isKnownDomain(c:Context,host:String,minConfidence:Int=70):Boolean{
  val normalized=normalizeDomain(host)?:return false
  return db(c).rawQuery("SELECT 1 FROM iocs WHERE ioc_type='domain' AND confidence>=? AND expires_at>? AND (lower(value)=? OR ? LIKE '%.' || lower(value)) LIMIT 1",arrayOf(minConfidence.coerceIn(0,100).toString(),System.currentTimeMillis().toString(),normalized,normalized)).use{it.moveToFirst()}
 }
 fun isKnownUrl(c:Context,rawUrl:String,minConfidence:Int=70):Boolean{
  val uri=runCatching{java.net.URI(rawUrl.trim()).normalize()}.getOrNull()?:return false
  val scheme=uri.scheme?.lowercase(java.util.Locale.ROOT)?:return false
  if(scheme !in setOf("http","https")||uri.host.isNullOrBlank()||uri.rawUserInfo!=null)return false
  val host=normalizeDomain(uri.host)?:return false
  val port=if(uri.port>=0) ":"+uri.port else ""
  val normalized=scheme+"://"+host+port+uri.rawPath.orEmpty()+(uri.rawQuery?.let{"?"+it}?: "")
  return db(c).rawQuery("SELECT 1 FROM iocs WHERE ioc_type='url' AND value=? AND confidence>=? AND expires_at>? LIMIT 1",arrayOf(normalized,minConfidence.coerceIn(0,100).toString(),System.currentTimeMillis().toString())).use{it.moveToFirst()}
 }
 /** Load active, high-confidence domain/URL indicators for synchronous tunnel checks. */
 fun loadHostIndicators(c:Context,minConfidence:Int=70):List<ThreatIntelStore.HostIndicator>{
  val now=System.currentTimeMillis()
  val result=linkedMapOf<String,ThreatIntelStore.HostIndicator>()
  db(c).rawQuery(
   "SELECT value,ioc_type FROM iocs WHERE confidence>=? AND expires_at>? AND ioc_type IN ('domain','url')",
   arrayOf(minConfidence.coerceIn(0,100).toString(),now.toString())
  ).use{cursor->
   while(cursor.moveToNext()){
    val value=cursor.getString(0)?:continue
    val type=cursor.getString(1)?:continue
    val host=if(type=="domain") normalizeDomain(value) else runCatching{
     val uri=java.net.URI(value)
     if(uri.scheme?.lowercase(java.util.Locale.ROOT) in setOf("http","https") && uri.rawUserInfo==null)
      uri.host?.let(::normalizeDomain) else null
    }.getOrNull()
    if(!host.isNullOrBlank()){
     val root=type=="domain"
     val previous=result[host]
     result[host]=ThreatIntelStore.HostIndicator(host,root || previous?.root==true)
    }
   }
  }
  return result.values.toList()
 }
 fun lastSync(c:Context)=c.getSharedPreferences(PREF,0).getLong("last_success",0L)
 fun status(c:Context)=c.getSharedPreferences(PREF,0).getString("status","Aucune synchronisation ThreatFox effectuée.")?:""
 fun record(c:Context,s:String){c.getSharedPreferences(PREF,0).edit().putLong("last_attempt",System.currentTimeMillis()).putString("status",s.take(220)).apply()}
 fun success(c:Context,received:Int,added:Int){
  val message="OK : "+received+" IOC reçus, "+added+" nouveaux ; "+count(c)+" conservés, "+activeCount(c)+" non expirés. Flux récent 7 jours."
  c.getSharedPreferences(PREF,0).edit().putLong("last_success",System.currentTimeMillis()).putLong("last_attempt",System.currentTimeMillis()).putString("status",message).apply()
 }
}

object ThreatFoxScheduler{
 private const val PERIODIC="ikar_threatfox_daily"
 private const val NOW="ikar_threatfox_now"
 fun enable(c:Context){
  val r=PeriodicWorkRequestBuilder<ThreatFoxWorker>(24,TimeUnit.HOURS).setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()).setBackoffCriteria(BackoffPolicy.EXPONENTIAL,30,TimeUnit.MINUTES).build()
  WorkManager.getInstance(c).enqueueUniquePeriodicWork(PERIODIC,ExistingPeriodicWorkPolicy.UPDATE,r)
 }
 fun updateNow(c:Context){
  if(!ThreatFoxStore.hasKey(c)){ThreatFoxStore.record(c,"Clé ThreatFox absente : synchronisation en attente.");return}
  val r=OneTimeWorkRequestBuilder<ThreatFoxWorker>().setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()).setBackoffCriteria(BackoffPolicy.EXPONENTIAL,30,TimeUnit.MINUTES).build()
  WorkManager.getInstance(c).enqueueUniqueWork(NOW,ExistingWorkPolicy.KEEP,r)
 }
}

class ThreatFoxWorker(c:Context,p:WorkerParameters):CoroutineWorker(c,p){
 override suspend fun doWork():Result{
  val auth=ThreatFoxStore.readKey(applicationContext)?:run{ThreatFoxStore.record(applicationContext,"Clé absente ou illisible.");return Result.failure()}
  return try{
   val body="""{"query":"get_iocs","days":7}""".toByteArray(Charsets.UTF_8)
   val conn=(URL("https://threatfox-api.abuse.ch/api/v1/").openConnection() as HttpURLConnection).apply{
    requestMethod="POST";connectTimeout=15000;readTimeout=30000;doOutput=true
    setRequestProperty("Auth-Key",auth);setRequestProperty("Content-Type","application/json");setRequestProperty("Accept","application/json");setRequestProperty("User-Agent","IKAR-Assistant-Android");setFixedLengthStreamingMode(body.size)
   }
   val root=try{
    conn.outputStream.use{it.write(body)}
    val code=conn.responseCode
    if(code==401||code==403)throw SecurityException("Auth-Key refusée")
    if(code !in 200..299)throw java.io.IOException("HTTP "+code)
    val raw=BoundedResponseReader.readUtf8(conn.inputStream,8_000_000,"ThreatFox")
    if(raw.isBlank())throw java.io.IOException("Réponse vide")
    JSONObject(raw)
   }finally{conn.disconnect()}
   val status=root.optString("query_status")
   if(status=="no_result"||status=="no_results"){ThreatFoxStore.success(applicationContext,0,0);return Result.success()}
   if(status!="ok"){ThreatFoxStore.record(applicationContext,"Réponse API non exploitable : "+status);return Result.retry()}
   val data=root.optJSONArray("data")?:JSONArray();val items=ArrayList<ThreatFoxStore.Ioc>(data.length())
   for(i in 0 until data.length()){
    val o=data.optJSONObject(i)?:continue
    val id=o.optString("id").takeIf{it.isNotBlank()}?:continue
    val value=o.optString("ioc").trim().takeIf{it.isNotBlank()}?:continue
    val type=o.optString("ioc_type").takeIf{it.isNotBlank()}?:continue
    val a=o.optJSONArray("tags")?:JSONArray()
    val tags=(0 until a.length()).map{a.optString(it).trim()}.filter{it.isNotBlank()}
    val ref=o.optString("reference").takeIf{it.startsWith("http://")||it.startsWith("https://")}
    items+=ThreatFoxStore.Ioc(id,value,type,o.optString("threat_type").takeIf{it.isNotBlank()},o.optString("malware_printable").takeIf{it.isNotBlank()}?:o.optString("malware").takeIf{it.isNotBlank()},o.optInt("confidence_level",0),o.optString("first_seen").takeIf{it.isNotBlank()},o.optString("last_seen").takeIf{it.isNotBlank()},ref,tags)
   }
   val added=ThreatFoxStore.merge(applicationContext,items);ThreatFoxStore.success(applicationContext,items.size,added);Result.success()
  }catch(e:SecurityException){ThreatFoxStore.record(applicationContext,"Clé ThreatFox refusée ; vérifie ton Auth-Key.");Result.failure()}
  catch(e:java.net.SocketTimeoutException){ThreatFoxStore.record(applicationContext,"Délai dépassé pendant la synchronisation.");Result.retry()}
  catch(e:java.io.IOException){ThreatFoxStore.record(applicationContext,"Erreur réseau ThreatFox : "+(e.message?:"inconnue"));Result.retry()}
  catch(e:Exception){ThreatFoxStore.record(applicationContext,"Erreur ThreatFox : "+e.javaClass.simpleName);Result.retry()}
 }
}
