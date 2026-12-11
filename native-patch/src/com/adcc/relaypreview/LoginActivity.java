package com.adcc.relaypreview;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.drawable.ColorDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Base64;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.webkit.CookieManager;
import android.webkit.JavascriptInterface;
import android.webkit.ValueCallback;
import android.net.http.SslError;
import android.webkit.RenderProcessGoneDetail;
import android.webkit.SslErrorHandler;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.Toast;
import android.widget.LinearLayout;
import android.widget.TextView;

import org.json.JSONObject;

import java.security.SecureRandom;

/**
 * v2.2 in-app web window for a station's own pages (login / check-in).
 *
 * The user logs in personally on the station's real page — Turnstile and
 * any OAuth (GitHub etc.) run in this app WebView on the user's device.
 * The session lives in the shared CookieManager (persistent, app-private)
 * plus the page's DOM storage, so it survives restarts.
 *
 * mode "login": when navigation leaves the /login page on the station's
 * own host, the token the site itself stored in its page storage
 * (auth_token / refresh_token / auth_user — the Sub2API frontend's keys,
 * found by reading its public JS bundles) is read out and returned to
 * MainActivity, which hands it to the page's credential store.
 * mode "browse": plain in-session browsing (check-in pages); the user
 * finishes with the top-right button.
 */
public class LoginActivity extends Activity {

    public static final String EXTRA_URL = "extra_url";
    public static final String EXTRA_MODE = "extra_mode";
    public static final String EXTRA_TITLE = "extra_title";
    public static final String EXTRA_DARK = "extra_dark";
    public static final String EXTRA_HINT = "extra_hint";
    public static final String EXTRA_ACCT_KEY = "extra_acct_key";
    private static volatile LoginActivity activeInstance = null;
    private Toast activeToast = null;
    private String acctKey = null;

    public static void closeActiveIfAny() {
        final LoginActivity inst = activeInstance;
        if (inst != null) {
            inst.runOnUiThread(new Runnable() {
                @Override public void run() {
                    if (!inst.finished) inst.cancelAndFinish();
                }
            });
        }
    }

    private void showToast(String msg, int dur) {
        try {
            if (activeToast != null) { activeToast.cancel(); activeToast = null; }
            activeToast = Toast.makeText(LoginActivity.this, msg, dur);
            activeToast.show();
        } catch (Exception ignored) {}
    }

    private void saveAcctCookiesIfNeeded() {
        try {
            CookieManager.getInstance().flush();
            if (acctKey != null && acctKey.length() > 0 && startOrigin != null && startOrigin.length() > 0) {
                MainActivity.saveOriginCookieSnapshot(LoginActivity.this, startOrigin, acctKey);
            }
        } catch (Exception ignored) {}
    }
    public static final String RESULT_CK_RESULT = "web_ck_result";
    public static final String RESULT_TOKEN = "web_token";
    public static final String RESULT_REFRESH = "web_refresh";
    public static final String RESULT_USER = "web_user";
    /** v2.2.3: full probe report JSON (tokens + via + per-endpoint hits). */
    public static final String RESULT_PROBE = "web_probe";
    /** v2.2.4: the station's own user id, read by the probe from the user
     *  object the site's frontend stored in its page storage (AgentRouter's
     *  API requires it as the New-Api-User header — bundle-verified). */
    public static final String RESULT_USER_ID = "web_user_id";
    /** v2.5.3: 「设为签到页」捕获——browse 模式下用户点该钮，把
     *  WebView 当前地址随结果带回，页面侧存进 st.ckPage。 */
    public static final String RESULT_CK_URL = "web_ck_url";
    public static final String RESULT_CK_BTN_SEL = "web_ck_btn_sel";
    public static final String RESULT_CK_BTN_TEXT = "web_ck_btn_text";
    private boolean pickingBtn = false;

    private WebView webView;
    private String mode = "login";
    private String hintJson = null;
    private boolean autoCkDone = false;
    private String startHost = "";
    private String startOrigin = "";
    private boolean startWasLogin = false;
    private boolean finished = false;
    private final Handler handler = new Handler(Looper.getMainLooper());

    /* v2.2.3 probe state (see captureAndFinish) */
    private boolean probeStarted = false;
    private boolean probeReported = false;
    private boolean probeAfterNav = false;
    private boolean probeTimeoutScheduled = false;
    private String probeJson = null;
    private String sessionNonce = "";

    private static String genSessionNonce() {
        byte[] b = new byte[18];
        new SecureRandom().nextBytes(b);
        return Base64.encodeToString(b, Base64.NO_WRAP);
    }

    /** The in-window probe script reports through this sink. */
    public class ProbeSink {
        @JavascriptInterface
        public void report(final String nonce, final String json) {
            runOnUiThread(new Runnable() {
                @Override public void run() {
                    if (finished || !probeStarted || nonce == null || !sessionNonce.equals(nonce)) return;
                    if (webView == null || !sameOrigin(webView.getUrl())) return;
                    probeJson = json;
                    probeReported = true;
                    finishWithProbe();
                }
            });
        }
    }

    public class PickSink {
        @JavascriptInterface
        public void picked(final String nonce, final String url, final String sel, final String txt) {
            runOnUiThread(new Runnable() {
                @Override public void run() {
                    if (finished || !pickingBtn || nonce == null || !sessionNonce.equals(nonce)) return;
                    if (webView == null || !sameOrigin(webView.getUrl())) return;
                    if (url != null && url.length() > 0 && !MirrorNativeKit.isHttpOrHttpsUrl(url)) return;
                    pickingBtn = false;
                    saveAcctCookiesIfNeeded();
                    String cleanTxt = txt != null ? txt.trim() : "";
                    String label = cleanTxt.length() > 0 ? ("「" + cleanTxt + "」") : (sel != null && sel.length() > 0 ? sel : "签到按钮");
                    showToast("已选中签到按钮：" + label, Toast.LENGTH_SHORT);
                    final Intent data = new Intent();
                    if (url != null) data.putExtra(RESULT_CK_URL, url);
                    if (sel != null) data.putExtra(RESULT_CK_BTN_SEL, sel);
                    if (txt != null) data.putExtra(RESULT_CK_BTN_TEXT, txt);
                    handler.postDelayed(new Runnable() {
                        @Override public void run() {
                            if (finished) return;
                            finished = true;
                            saveAcctCookiesIfNeeded();
                            setResult(RESULT_OK, data);
                            finish();
                        }
                    }, 380);
                }
            });
        }

        @JavascriptInterface
        public void openFrame(final String nonce, final String frameUrl) {
            runOnUiThread(new Runnable() {
                @Override public void run() {
                    if (finished || !pickingBtn || webView == null || nonce == null || !sessionNonce.equals(nonce)) return;
                    if (!MirrorNativeKit.isHttpOrHttpsUrl(frameUrl) || !sameOrigin(frameUrl)) return;
                    showToast("检测到内嵌签到页，正在进入供选按钮…", Toast.LENGTH_SHORT);
                    try { webView.loadUrl(frameUrl); } catch (Exception ignored) {}
                }
            });
        }
    }

    public class AutoCkSink {
        @JavascriptInterface
        public void done(final String nonce, final String payload) {
            runOnUiThread(new Runnable() {
                @Override public void run() {
                    if (finished || autoCkDone || nonce == null || !sessionNonce.equals(nonce)) return;
                    if (webView == null || !sameOrigin(webView.getUrl())) return;
                    autoCkDone = true;
                    saveAcctCookiesIfNeeded();
                    final Intent data = new Intent();
                    if (payload != null && payload.length() > 0) {
                        data.putExtra(RESULT_CK_RESULT, payload);
                    }
                    handler.postDelayed(new Runnable() {
                        @Override public void run() {
                            if (finished) return;
                            finished = true;
                            saveAcctCookiesIfNeeded();
                            setResult(RESULT_OK, data);
                            finish();
                        }
                    }, 950);
                }
            });
        }
    }

    // ==AUTOCK-JS-BEGIN==
    private static final String AUTOCK_JS =
            "(function(__NONCE__,H){if(window.__JZ_AUTOCK_ON__)return;window.__JZ_AUTOCK_ON__=1;var D=document,dn=0;function ban(msg,ok){try{var b=D.getElementById('__jz_autock_ban');if(!b){b=D.createElement('div');b.id='__jz_autock_ban';b.style.cssText='position:fixed;left:12px;right:12px;top:10px;z-index:2147483647;padding:9px 14px;border-radius:12px;font-size:13px;font-weight:700;text-align:center;color:#fff;box-shadow:0 6px 20px rgba(0,0,0,.24);pointer-events:none;transition:background .2s ease;';(D.body||D.documentElement).appendChild(b);}b.style.background=ok?'#0e9f6e':'#5b5cf6';b.textContent=msg;}catch(e){}}function rp(o){if(dn)return;dn=1;try{RelayAutoCkSink.done(__NONCE__,JSON.stringify(o||{}));}catch(e){}}function vs(e){if(!e||e.nodeType!==1)return 0;var p=e,w=(e.ownerDocument&&e.ownerDocument.defaultView)||window;while(p&&p.nodeType===1){if(p.hidden||p.getAttribute('aria-hidden')==='true')return 0;try{var s=w.getComputedStyle(p);if(s.display==='none'||s.visibility==='hidden'||s.opacity==='0')return 0;}catch(ex){}if(p.tagName==='BODY')break;p=p.parentElement;}return 1;}function tx(e){return String(e&&(e.innerText||e.textContent||e.value)||'').replace(/\\s+/g,' ').trim();}function allDocs(){var out=[D];try{var ifs=D.querySelectorAll('iframe');for(var i=0;i<ifs.length;i++){try{var cd=ifs[i].contentDocument;if(cd&&cd.body&&out.indexOf(cd)<0)out.push(cd);}catch(e){}}}catch(e){}return out;}function qaAll(sel){var out=[],ds=allDocs();for(var i=0;i<ds.length;i++){try{var nl=ds[i].querySelectorAll(sel);for(var j=0;j<nl.length;j++)out.push(nl[j]);}catch(e){}}return out;}var CH_SEL=\"iframe[src*='challenges.cloudflare.com'],iframe[src*='turnstile'],iframe[src*='hcaptcha'],iframe[src*='recaptcha'],.cf-turnstile,[data-sitekey]\";var CH_RE=/安全验证|请完成安全验证|安全校验|Turnstile\\s*token|请验证您是真人|请完成验证|人机验证|Verify you are human|Checking your browser/i;var CH_ERR=/turnstile|captcha|安全验证|人机验证|请完成验证/i;var LOAD_RE=/^(加载中|载入中|loading|正在加载|请稍候)[\\.…]*$/i;var CL=/签到|领取|打卡|福利|补满|check[\\s-]?in|daily\\s?check|claim/i;var EXACT=/^(签到|领取|打卡|立即领取|立即签到|点击签到|每日签到|马上签到|领取额度|领取福利|补满额度|每日打卡|check[\\s-]?in|claim|claim\\s?now)$/i;var STRONG=/立即签到|点击签到|每日签到|马上签到|签到领|打卡签到|领取今日|领取奖励|立即领取|领取额度|每日打卡|check[\\s-]?in|claim\\s?now/i;var AL=/已签到|已领取|已打卡|签到完成|已连续签到|明日再来|明天再来|今日已签|今日已领|已完成签到|已补满|额度已满|今日已满|无可领|无需领取|暂不可领|已领完|already.*check|claimed/i;var OK=/签到成功|领取成功|打卡成功|成功签到|成功领取|已到账|补满成功|已补满|补足成功|额度已发放|奖励已发放|发放成功|恭喜获得|check[\\s-]?in.*success|claimed.*success/i;var BD=/退出|注销|删除|重置|logout|delete|说明|规则|记录|历史|日志|排行|新窗口|打开|加入|邀请|教程|文档|保存|修改|更新|编辑|取消|关闭|返回|设置/i;var chT0=0,chDone=0,chMs=0,chScr=0;function cf(){var a=qaAll('input[name*=turnstile],textarea[name*=turnstile],input[name*=captcha-response],textarea[name*=captcha-response]');for(var i=0;i<a.length;i++)if(String(a[i].value||'').trim().length>=10)return 1;return 0;}function chDom(){var c=qaAll(CH_SEL);for(var i=0;i<c.length;i++)if(vs(c[i]))return 1;var dls=qaAll('[role=dialog],[class*=modal],[class*=dialog],[role=alert],[class*=toast],[class*=message]');for(var j=0;j<dls.length;j++){if(vs(dls[j])&&CH_RE.test(tx(dls[j])))return 1;}return 0;}function scrollCh(){if(chScr)return;var c=qaAll(CH_SEL);for(var i=0;i<c.length;i++){if(vs(c[i])){chScr=1;try{c[i].scrollIntoView({block:'center',inline:'center'});}catch(e){}return;}}}function ch(){var d=chDom(),tok=cf();if(d&&!chT0)chT0=Date.now();if(tok){if(chT0&&!chDone){chDone=1;chMs=Date.now()-chT0;}return 0;}if(d){scrollCh();return 1;}if(chT0&&!chDone){chDone=1;chMs=Date.now()-chT0;}return 0;}function inNav(e){return !!(e.closest&&e.closest('nav,aside,header,[class*=sidebar i],[class*=sidenav i],[class*=menu i],[class*=navbar i]'));}function sc(){var ds=allDocs();if(H&&H.sel){for(var di=0;di<ds.length;di++){try{var q=ds[di].querySelector(H.sel);if(q&&vs(q)){var qt=tx(q)||'';if(LOAD_RE.test(qt))return{c:null,a:null,loading:1};var qd=!!q.disabled||q.getAttribute('aria-disabled')==='true';var txtOk=!H.text||!qt||qt.indexOf(H.text)>=0||AL.test(qt);if(txtOk){if(qd||AL.test(qt))return{c:null,a:{e:q,t:qt||H.text||'已签到'}};if(!BD.test(qt.replace(/\\s+/g,'')))return{c:{e:q,t:qt||H.text||'custom'},a:null};}}}catch(e){}}}if(H&&H.text){var bH=null,bL=999;var c1=qaAll('button,a,[role=button],input[type=button],input[type=submit]');for(var j=0;j<c1.length;j++){var he=c1[j];if(!vs(he))continue;var ht=tx(he);if(ht&&ht.length<=40&&ht.indexOf(H.text)>=0){var hd=!!he.disabled||he.getAttribute('aria-disabled')==='true';if(hd||AL.test(ht))return{c:null,a:{e:he,t:ht}};if(ht.length<bL){bL=ht.length;bH={e:he,t:ht};}}}if(bH)return{c:bH,a:null};}var es=qaAll('button,a,[role=button],input[type=button],input[type=submit]'),best=null,bestP=-1,a=null;for(var i=0;i<es.length;i++){var e=es[i];if(!vs(e))continue;var t=tx(e),s=t.replace(/\\s+/g,'');if(!s||s.length>36||BD.test(s))continue;var d=!!e.disabled||e.getAttribute('aria-disabled')==='true';if(AL.test(s)){if(!a)a={e:e,t:t};continue;}if(!d&&CL.test(s)){var nav=inNav(e);var p=nav?20:(EXACT.test(s)?95:(STRONG.test(s)?80:60));if(p>bestP){bestP=p;best={e:e,t:t};}}}return{c:best,a:a};}function pt(){var n=qaAll('[class*=toast],[class*=message],[class*=alert],[role=alert],[class*=notify],[class*=snack]'),o=[];for(var i=0;i<n.length;i++)if(vs(n[i])){var t=tx(n[i]);if(t)o.push(t);}return o.join(' · ');}function mok(){var m=qaAll('[role=dialog] button,[class*=modal] button,[class*=dialog] button,[class*=popup] button');for(var i=0;i<m.length;i++){var b=m[i];if(!vs(b)||b.disabled)continue;if(/^(确认|确定|提交|继续|签到|立即签到|领取|验证|确认签到|confirm|submit|ok|verify)$/i.test(tx(b).replace(/\\s+/g,''))){try{b.scrollIntoView({block:'center'});b.click();}catch(e){}return 1;}}return 0;}var clicked=0,clickAt=0,clicking=0,clickedEl=null;var net={ok:0,al:0,exp:0,err:'',chErr:0,hits:0,msg:'',amt:null,quota:null};var IGN=/cdn-cgi\\/|sentry|analytics|collect|telemetry|heartbeat|ping|gtag|clarity/i;var BADREQ=/\\/(logout|login|refresh|auth\\/|oauth|pay|order|delete|password|token|key|log|event|track|stat|profile|setting|upload|chat|completions|responses)/i;var CKURL=/check[_-]?in|sign|welfare|claim|reward|bonus|daily|clock|free|topup|quota|grant|credit/i;function eatNet(u,m,st,body){if(!clicked)return;var ul=String(u||'').toLowerCase(),ml=String(m||'GET').toUpperCase();if(IGN.test(ul))return;if(ml==='GET')return;if(BADREQ.test(ul)&&!CKURL.test(ul))return;net.hits++;var j=null;try{j=JSON.parse(body||'');}catch(e){}var msg=(j&&(j.message||j.msg||(j.error&&j.error.message)))||'';var bStr=String(msg||body||'').slice(0,300);if(st===401||st===403){if(j||/unauth|login|登录|失效/i.test(bStr))net.exp=1;return;}if(st===409||/already|claimed|已签|已领|已补满|重复签到|明天再来|明日再来/i.test(bStr)){net.al=1;net.msg=msg;return;}if(CH_ERR.test(bStr)){net.chErr=1;return;}if(st>=200&&st<300){if(j&&(j.success===false||(typeof j.code==='number'&&j.code!==0))){net.err=msg||('错误码 '+j.code);return;}var d=(j&&j.data&&typeof j.data==='object')?j.data:(j||{});var hasAmt=false;var qk=['quota_awarded','quota'];for(var qi=0;qi<qk.length;qi++)if(d[qk[qi]]!=null&&isFinite(Number(d[qk[qi]]))){net.quota=Number(d[qk[qi]]);hasAmt=true;break;}if(net.quota==null){var ak=['amount','reward','bonus','granted','added','claimed_amount','credit'];for(var ai=0;ai<ak.length;ai++)if(d[ak[ai]]!=null&&isFinite(Number(d[ak[ai]]))){net.amt=Number(d[ak[ai]]);hasAmt=true;break;}}if(CKURL.test(ul)||hasAmt||OK.test(bStr)){net.ok=1;net.msg=msg;}}}function armWin(w){if(!w||w.__JZ_ACNET__)return;w.__JZ_ACNET__=1;try{var of=w.fetch;if(of)w.fetch=function(i,o){var u=(typeof i==='string')?i:(i&&i.url)||'',m=(o&&o.method)||(i&&i.method)||'GET';return of.apply(this,arguments).then(function(r){try{r.clone().text().then(function(t){eatNet(u,m,r.status,t);});}catch(e){}return r;});};}catch(e){}try{var xo=w.XMLHttpRequest.prototype.open,xs=w.XMLHttpRequest.prototype.send;w.XMLHttpRequest.prototype.open=function(m,u){this.__am=m;this.__au=u;return xo.apply(this,arguments);};w.XMLHttpRequest.prototype.send=function(){this.addEventListener('load',function(){try{eatNet(this.__au,this.__am,this.status,this.responseText||'');}catch(e){}});return xs.apply(this,arguments);};}catch(e){}}function armAll(){var ds=allDocs();for(var i=0;i<ds.length;i++){try{armWin(ds[i].defaultView);}catch(e){}}}armAll();ban('正在定位签到按钮并等待安全验证…',0);var sc0=0,cfW=0,pc=0,preHits=0,ticks=0;function loop(){if(dn)return;ticks++;armAll();var t=pt(),h=clicked?OK.test(t):false,s=sc(),chPend=ch()||(CH_ERR.test(t)&&!cf()),tok=cf();if(net.exp){ban('登录已失效，请重新登录',0);rp({needLogin:true,clicked:!!clicked,chPassed:!!chDone,chMs:chMs});return;}var btnDis=!!(clicked&&clickedEl&&(!clickedEl.isConnected||clickedEl.disabled||clickedEl.getAttribute('aria-disabled')==='true'));if(clicked&&(net.ok||(h&&(Date.now()-clickAt>=650)))){var okTitle=chDone?'✓ 安全验证已通过 · 签到完成，即将自动返回核验余额…':'✓ 签到请求已提交成功 · 即将自动返回核验余额…';ban(okTitle,1);rp({ok:true,clicked:true,netOk:!!net.ok,successHint:!!h,btnDis:btnDis,netAmt:net.amt,netQuota:net.quota,chPassed:!!chDone,chMs:chMs,text:net.msg||t});return;}if(net.al||(clicked&&s.a&&!chPend&&Date.now()-clickAt>=700)||(!clicked&&ticks>=6&&s.a&&!s.c&&!chPend)){ban('✓ 页面显示今日已签 · 即将自动返回…',1);rp({ok:true,already:true,clicked:!!clicked,chPassed:!!chDone,chMs:chMs,text:net.msg||t||(s.a&&s.a.t)||''});return;}if(clicked&&net.err&&!chPend&&!net.chErr){ban('签到返回提示：'+net.err+' · 可手动确认后点右上角返回',0);if(ticks<45){setTimeout(loop,1200);return;}}if(chPend){if(!sc0){sc0=1;preHits=net.hits;}ban('正在等待安全验证自动通过，请稍候…',0);if(ticks<50)setTimeout(loop,1000);else ban('安全验证等待超时 · 可手动验证后点右上角「返回」',0);return;}if(sc0||tok||net.chErr){ban('✓ 安全验证已通过 · 正在提交签到…',1);cfW++;if(cfW>=2&&!pc&&net.hits<=preHits&&mok()){pc=1;}if(ticks<54){setTimeout(loop,1000);return;}}if(!clicked&&!clicking&&s.c){clicking=1;var targetEl=s.c.e,targetTxt=s.c.t;ban('已定位「'+targetTxt+'」· 正在滚动并自动点击…',0);try{targetEl.scrollIntoView({behavior:'instant',block:'center',inline:'center'});}catch(e){try{targetEl.scrollIntoView(true);}catch(e2){}}setTimeout(function(){if(dn)return;net={ok:0,al:0,exp:0,err:'',chErr:0,hits:0,msg:'',amt:null,quota:null};clicked=1;clickAt=Date.now();clickedEl=targetEl;preHits=0;ban('已点击「'+targetTxt+'」· 等待签到响应与安全验证…',0);try{targetEl.click();}catch(e){}setTimeout(loop,950);},380);return;}if(ticks<48){setTimeout(loop,950);return;}ban('等待超时 · 可手动签到后点右上角「返回」',0);}setTimeout(loop,600);})";
    // ==AUTOCK-JS-END==

    private static final String PICK_ON_JS =
            "(function(__NONCE__){"
            + "function rmBan(d){try{var b=d.getElementById('__jz_pick_ban');if(b)b.remove();}catch(e){}}"
            + "function showBan(d,msg,ok){try{rmBan(d);var b=d.createElement('div');b.id='__jz_pick_ban';"
            + "b.style.cssText='position:fixed;left:12px;right:12px;top:10px;z-index:2147483647;padding:9px 14px;border-radius:12px;font-size:13px;font-weight:700;text-align:center;color:#fff;box-shadow:0 6px 20px rgba(0,0,0,.28);pointer-events:none;background:'+(ok?'#059669':'#4f46e5')+';';"
            + "b.textContent=msg;(d.body||d.documentElement).appendChild(b);}catch(e){}}"
            + "function buildSel(el){if(!el||el.nodeType!==1)return '';if(el.id&&!/\\s/.test(el.id))return '#'+el.id;"
            + "var p=[],c=el;for(var d=0;d<4&&c&&c.nodeType===1;d++){var tag=c.tagName.toLowerCase();var ix=1,sib=c;"
            + "while((sib=sib.previousElementSibling)){if(sib.tagName===c.tagName)ix++;}"
            + "p.unshift(tag+':nth-of-type('+ix+')');c=c.parentElement;}return p.join('>');}"
            + "function findHitBtn(d,x,y,raw){var el=(raw&&raw.nodeType===1)?raw:(raw&&raw.parentElement?raw.parentElement:null);"
            + "try{var fp=d.elementFromPoint(x,y);if(fp&&fp.nodeType===1)el=fp;"
            + "while(el&&el.shadowRoot&&el.shadowRoot.elementFromPoint){var sr=el.shadowRoot.elementFromPoint(x,y);if(!sr||sr===el)break;el=sr;}}catch(e){}"
            + "var btn=(el&&el.closest)?el.closest('button,a,[role=button],input[type=button],input[type=submit]'):null;"
            + "if(!btn){try{var cands=d.querySelectorAll('button,a,[role=button],input[type=button],input[type=submit]');"
            + "var bestArea=1e12;for(var i=0;i<cands.length;i++){var r=cands[i].getBoundingClientRect();"
            + "if(r.width>4&&r.height>4&&x>=r.left-6&&x<=r.right+6&&y>=r.top-6&&y<=r.bottom+6){"
            + "var area=r.width*r.height;if(area<bestArea){bestArea=area;btn=cands[i];}}}}catch(e){}}"
            + "if(!btn&&el&&el.closest)btn=el.closest('div,span,li')||el;return btn||el;}"
            + "function offAll(keepBan){window.__ckPickOn=false;if(!keepBan)rmBan(document);"
            + "var ws=[window];try{var ifs=document.querySelectorAll('iframe');for(var i=0;i<ifs.length;i++){try{if(ifs[i].contentWindow)ws.push(ifs[i].contentWindow);}catch(e){}}}catch(e){}"
            + "for(var j=0;j<ws.length;j++){try{var w=ws[j];w.__ckPickOn=false;"
            + "if(w.__ckTs)w.removeEventListener('touchstart',w.__ckTs,true);"
            + "if(w.__ckTe)w.removeEventListener('touchend',w.__ckTe,true);"
            + "if(w.__ckCk)w.removeEventListener('click',w.__ckCk,true);}catch(e){}}}"
            + "window.__ckPickOff=offAll;"
            + "function pickElem(w,el){if(!el||el.nodeType!==1)return;"
            + "if(el.tagName==='IFRAME'){var src=String(el.src||el.getAttribute('src')||'').trim();"
            + "if(src.indexOf('http://')===0||src.indexOf('https://')===0){offAll(false);try{RelayPickSink.openFrame(__NONCE__,src);}catch(e){}return;}}"
            + "var txt=String(el.innerText||el.textContent||el.value||el.getAttribute('aria-label')||'').replace(/\\s+/g,' ').trim().slice(0,40);"
            + "var sel=buildSel(el);try{el.style.outline='3px solid #10b981';el.style.outlineOffset='2px';el.style.boxShadow='0 0 0 5px rgba(16,185,129,.35)';}catch(e){}"
            + "var hitUrl=location.href;try{if(w&&w.location&&w.location.href&&w.location.href!=='about:blank')hitUrl=w.location.href;}catch(e){}"
            + "offAll(true);showBan(document,'✓ 已选中：'+(txt||sel||'签到按钮'),true);"
            + "try{RelayPickSink.picked(__NONCE__,hitUrl,sel,txt);}catch(err){showBan(document,'回调异常：'+err,false);}}"
            + "function attach(w){if(!w||!w.document)return;var d=w.document;"
            + "try{if(w.__ckTs)w.removeEventListener('touchstart',w.__ckTs,true);"
            + "if(w.__ckTe)w.removeEventListener('touchend',w.__ckTe,true);"
            + "if(w.__ckCk)w.removeEventListener('click',w.__ckCk,true);}catch(e){}"
            + "var sx=0,sy=0,st=0;w.__ckPickOn=true;"
            + "w.__ckTs=function(e){if(!window.__ckPickOn||!e.touches||e.touches.length!==1)return;sx=e.touches[0].clientX;sy=e.touches[0].clientY;st=Date.now();};"
            + "w.__ckTe=function(e){if(!window.__ckPickOn||!e.changedTouches||!e.changedTouches.length)return;"
            + "var t=e.changedTouches[0];if(Math.abs(t.clientX-sx)>16||Math.abs(t.clientY-sy)>16||Date.now()-st>800)return;"
            + "e.preventDefault();e.stopPropagation();if(e.stopImmediatePropagation)e.stopImmediatePropagation();"
            + "var hit=findHitBtn(d,t.clientX,t.clientY,e.target);pickElem(w,hit);};"
            + "w.__ckCk=function(e){if(!window.__ckPickOn)return;e.preventDefault();e.stopPropagation();if(e.stopImmediatePropagation)e.stopImmediatePropagation();"
            + "var hit=findHitBtn(d,e.clientX,e.clientY,e.target);pickElem(w,hit);};"
            + "w.addEventListener('touchstart',w.__ckTs,true);w.addEventListener('touchend',w.__ckTe,true);w.addEventListener('click',w.__ckCk,true);}"
            + "window.__ckPickOn=true;attach(window);"
            + "try{var ifs=document.querySelectorAll('iframe');for(var i=0;i<ifs.length;i++){try{if(ifs[i].contentWindow&&ifs[i].contentDocument)attach(ifs[i].contentWindow);}catch(e){}}}catch(e){}"
            + "showBan(document,'选钮模式已开启 · 请直接点击页面上的签到按钮',false);"
            + "})";

    private static final String PICK_OFF_JS =
            "(function(){try{if(window.__ckPickOff)window.__ckPickOff(false);else{window.__ckPickOn=false;var b=document.getElementById('__jz_pick_ban');if(b)b.remove();}}catch(e){}})()";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        MirrorNativeKit.installCrashHandler(this);

        Intent in = getIntent();
        final String url = in.getStringExtra(EXTRA_URL);
        mode = in.getStringExtra(EXTRA_MODE);
        if (mode == null) mode = "login";
        activeInstance = this;
        sessionNonce = genSessionNonce();
        hintJson = in.getStringExtra(EXTRA_HINT);
        acctKey = in.getStringExtra(EXTRA_ACCT_KEY);
        String title = in.getStringExtra(EXTRA_TITLE);
        if (url == null || !MirrorNativeKit.isHttpOrHttpsUrl(url)) {
            MirrorNativeKit.appendDiagLogEx(this, "WARN", "login-web", String.valueOf(url), 0, "拒绝打开非法协议地址", false);
            finish(); return;
        }
        startHost = MirrorNativeKit.hostOfUrl(url);
        startOrigin = MirrorNativeKit.originOfUrl(url);
        startWasLogin = url.toLowerCase(java.util.Locale.US).contains("/login");

        int extraDark = in.getIntExtra(EXTRA_DARK, -1);
        boolean night;
        if (extraDark >= 0) {
            night = extraDark == 1;
        } else {
            String prefTheme = MirrorNativeKit.getThemeMode(this);
            if ("dark".equals(prefTheme)) night = true;
            else if ("light".equals(prefTheme)) night = false;
            else night = (getResources().getConfiguration().uiMode
                    & android.content.res.Configuration.UI_MODE_NIGHT_MASK)
                    == android.content.res.Configuration.UI_MODE_NIGHT_YES;
        }
        int barBg = night ? Color.parseColor("#0b0e14") : Color.parseColor("#f7f8fc");
        int barTx = night ? Color.parseColor("#f2f6ff") : Color.parseColor("#181a2a");
        int accent = night ? Color.parseColor("#00e5b0") : Color.parseColor("#5b5cf6");
        int hairColor = night ? 0x2194AFEB : 0x16181A2A;
        getWindow().setBackgroundDrawable(new ColorDrawable(barBg));
        getWindow().setStatusBarColor(barBg);
        getWindow().setNavigationBarColor(barBg);
        if (Build.VERSION.SDK_INT >= 23) {
            View decor = getWindow().getDecorView();
            int vis = decor.getSystemUiVisibility();
            if (night) {
                vis &= ~View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
                if (Build.VERSION.SDK_INT >= 26) {
                    vis &= ~View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
                }
            } else {
                vis |= View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
                if (Build.VERSION.SDK_INT >= 26) {
                    vis |= View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
                }
            }
            decor.setSystemUiVisibility(vis);
        }

        /* --- top bar: close | title | done --- */
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(barBg);
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setBackgroundColor(barBg);
        float den = getResources().getDisplayMetrics().density;
        int pad = (int) (8 * den);
        int bPad = (int) (8 * den);
        bar.setPadding(pad, 0, pad, 0);

        Button closeBtn = new Button(this);
        closeBtn.setText("✕");
        closeBtn.setTextSize(16);
        closeBtn.setTextColor(barTx);
        closeBtn.setBackgroundColor(Color.TRANSPARENT);
        closeBtn.setMinWidth(0);
        closeBtn.setMinimumWidth(0);
        closeBtn.setPadding(bPad, 0, bPad, 0);
        closeBtn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { cancelAndFinish(); }
        });

        TextView titleView = new TextView(this);
        titleView.setText(title == null ? "" : title);
        titleView.setTextSize(15);
        titleView.setSingleLine(true);
        titleView.setEllipsize(android.text.TextUtils.TruncateAt.END);
        titleView.setTextColor(barTx);
        titleView.setGravity(Gravity.CENTER_VERTICAL | Gravity.START);
        LinearLayout.LayoutParams tp = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.MATCH_PARENT, 1f);
        titleView.setLayoutParams(tp);

        Button doneBtn = new Button(this);
        doneBtn.setText("login".equals(mode) ? "完成" : "返回");
        doneBtn.setTextSize(14);
        doneBtn.setTextColor(accent);
        doneBtn.setBackgroundColor(Color.TRANSPARENT);
        doneBtn.setMinWidth(0);
        doneBtn.setMinimumWidth(0);
        doneBtn.setPadding(bPad, 0, bPad, 0);
        doneBtn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { captureAndFinish(); }
        });

        Button ckBtn = null;
        boolean isBrowse = "browse".equals(mode);
        if (isBrowse) {
            ckBtn = new Button(this);
            ckBtn.setText("设为签到页");
            ckBtn.setTextSize(14);
            ckBtn.setTextColor(accent);
            ckBtn.setBackgroundColor(Color.TRANSPARENT);
            ckBtn.setMinWidth(0);
            ckBtn.setMinimumWidth(0);
            ckBtn.setPadding(bPad, 0, bPad, 0);
            ckBtn.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    if (finished) return;
                    String cur = webView != null ? webView.getUrl() : null;
                    if (!MirrorNativeKit.isHttpOrHttpsUrl(cur)) {
                        showToast("当前页面尚未加载完成", Toast.LENGTH_SHORT);
                        return;
                    }
                    finished = true;
                    saveAcctCookiesIfNeeded();
                    Intent data = new Intent();
                    data.putExtra(RESULT_CK_URL, cur);
                    setResult(RESULT_OK, data);
                    finish();
                }
            });
        }

        int barH = (int) (52 * den);
        bar.addView(closeBtn, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, barH));
        bar.addView(titleView);
        if (isBrowse) {
            final Button pickBtn = new Button(this);
            pickBtn.setText("选按钮");
            pickBtn.setTextSize(14);
            pickBtn.setTextColor(accent);
            pickBtn.setBackgroundColor(Color.TRANSPARENT);
            pickBtn.setMinWidth(0);
            pickBtn.setMinimumWidth(0);
            pickBtn.setPadding(bPad, 0, bPad, 0);
            pickBtn.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    pickingBtn = !pickingBtn;
                    pickBtn.setText(pickingBtn ? "取消选" : "选按钮");
                    if (webView == null) return;
                    if (pickingBtn) {
                        webView.evaluateJavascript(PICK_ON_JS + "(" + JSONObject.quote(sessionNonce) + ")", null);
                    } else {
                        webView.evaluateJavascript(PICK_OFF_JS, null);
                    }
                }
            });
            bar.addView(pickBtn, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, barH));
        }
        if (ckBtn != null) {
            bar.addView(ckBtn, new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT, barH));
        }
        bar.addView(doneBtn, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, barH));
        root.addView(bar, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, barH));
        View divider = new View(this);
        divider.setBackgroundColor(hairColor);
        root.addView(divider, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, Math.max(1, (int) (den * 0.75f))));

        /* --- web view --- */
        webView = new WebView(this);
        webView.setBackgroundColor(barBg);
        WebSettings s = webView.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setUseWideViewPort(true);
        s.setLoadWithOverviewMode(true);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        s.setGeolocationEnabled(false);
        s.setAllowFileAccessFromFileURLs(false);
        s.setAllowUniversalAccessFromFileURLs(false);
        if (Build.VERSION.SDK_INT >= 21) {
            s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        }
        CookieManager cm = CookieManager.getInstance();
        cm.setAcceptCookie(true);
        cm.setAcceptThirdPartyCookies(webView, true);
        if ("login".equals(mode)) {
            webView.addJavascriptInterface(new ProbeSink(), "MuseProbeSink");
        } else if ("browse".equals(mode)) {
            webView.addJavascriptInterface(new PickSink(), "RelayPickSink");
        } else if ("autock".equals(mode)) {
            webView.addJavascriptInterface(new AutoCkSink(), "RelayAutoCkSink");
        }
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                Uri u = request != null ? request.getUrl() : null;
                if (u == null) return true;
                String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase();
                return !("http".equals(scheme) || "https".equals(scheme));
            }
            @Override
            public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
                if (request != null && !request.isForMainFrame()) return;
                String u = (request != null && request.getUrl() != null) ? request.getUrl().toString() : startOrigin;
                String msg = (Build.VERSION.SDK_INT >= 23 && error != null)
                        ? ("code=" + error.getErrorCode() + " " + String.valueOf(error.getDescription()))
                        : "webview load error";
                MirrorNativeKit.appendDiagLogEx(LoginActivity.this, "ERR", "login-web", u, 0, msg, false);
            }
            @Override
            public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
                String u = error != null ? error.getUrl() : startOrigin;
                int code = error != null ? error.getPrimaryError() : -1;
                MirrorNativeKit.appendDiagLogEx(LoginActivity.this, "ERR", "login-ssl", u, 0, "SSL证书校验失败 primaryError=" + code, false);
                if (handler != null) handler.cancel();
            }
            @Override
            public boolean onRenderProcessGone(WebView view, RenderProcessGoneDetail detail) {
                boolean crashed = Build.VERSION.SDK_INT >= 26 && detail != null && detail.didCrash();
                MirrorNativeKit.appendDiagLogEx(LoginActivity.this, "CRASH", "login-crash", startOrigin, 0,
                        "登录窗 WebView 渲染进程退出 didCrash=" + crashed, true);
                cancelAndFinish();
                return true;
            }
            @Override
            public void onPageFinished(WebView view, String u) {
                CookieManager.getInstance().flush();
                if (pickingBtn && !finished && sameOrigin(u)) {
                    handler.postDelayed(new Runnable() {
                        @Override public void run() {
                            if (pickingBtn && !finished && webView != null && sameOrigin(webView.getUrl())) {
                                try { webView.evaluateJavascript(PICK_ON_JS + "(" + JSONObject.quote(sessionNonce) + ")", null); } catch (Exception ignored) {}
                            }
                        }
                    }, 300);
                }
                if (probeAfterNav && !probeStarted) {
                    if (sameOrigin(u)) {
                        probeAfterNav = false;
                        startProbe();
                        return;
                    } else if (u != null && !u.startsWith("about:")) {
                        probeAfterNav = false;
                        legacyCaptureAndFinish();
                        return;
                    }
                }
                if ("autock".equals(mode) && !finished && !autoCkDone && sameOrigin(u)) {
                    handler.postDelayed(new Runnable() {
                        @Override public void run() {
                            if (finished || autoCkDone || webView == null || !sameOrigin(webView.getUrl())) return;
                            try {
                                String hintArg = (hintJson != null && hintJson.length() > 0)
                                        ? MirrorNativeKit.safeJsonObjectPayload(hintJson)
                                        : "null";
                                webView.evaluateJavascript(
                                        AUTOCK_JS + "(" + JSONObject.quote(sessionNonce) + "," + hintArg + ")", null);
                            } catch (Exception ignored) {}
                        }
                    }, 900);
                }
                maybeAutoFinish(u);
            }
        });
        root.addView(webView, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));
        setContentView(root);
        webView.loadUrl(url);
    }

    /** URL currently scheduled for auto-finish; fires only if the WebView is
     *  still on this exact URL when the delay elapses. */
    private String pendingFinishUrl = null;

    /** Paths that mean "still inside the login flow" — never auto-finish here.
     *  /oauth/* is the SPA callback route of classic New API frontends
     *  (AgentRouter code-verified): after GitHub redirects back there, the
     *  page still has to exchange the code via XHR — that XHR's response is
     *  what sets the session cookie. The old logic finished 600 ms after
     *  that page loaded, destroying the WebView mid-exchange, so no session
     *  ever landed and the app reported "no login state detected" for every
     *  GitHub-login station (real-device bug, v2.2.2). */
    private boolean isLoginFlowPath(String u) {
        if (u == null) return true;
        String p = "";
        try { p = Uri.parse(u).getPath(); } catch (Exception ignored) {}
        if (p == null) p = "";
        return p.contains("/login") || p.contains("/sign-in") || p.contains("/register")
                || p.contains("/oauth") || p.contains("/auth/");
    }

    /** Login mode only: landing on a settled non-login page of the station
     *  host = login done. "Settled" = the same URL is still current 1.5 s
     *  later, so SPA post-login exchanges/redirects get to complete first. */
    private void maybeAutoFinish(final String u) {
        if (finished || !"login".equals(mode) || !startWasLogin || u == null) return;
        if (!sameOrigin(u) || isLoginFlowPath(u)) { pendingFinishUrl = null; return; }
        if (u.equals(pendingFinishUrl)) return; /* already scheduled */
        pendingFinishUrl = u;
        handler.postDelayed(new Runnable() {
            @Override public void run() {
                if (finished || webView == null) return;
                String now = webView.getUrl();
                if (u.equals(now) && sameOrigin(now) && !isLoginFlowPath(now)) {
                    captureAndFinish();
                } else {
                    pendingFinishUrl = null;
                }
            }
        }, 1500);
    }

    private boolean sameOrigin(String u) {
        if (u == null || startOrigin.length() == 0) return false;
        return startOrigin.equals(MirrorNativeKit.originOfUrl(u));
    }

    /**
     * v2.2.3: before the window closes, probe from inside the window itself.
     * Instead of guessing where a station keeps its login proof, run a
     * script in the station's own page context that (1) tries the read
     * endpoints of both API families with the window's credentials,
     * (2) scans ALL localStorage keys for token-like values and for the
     * user object the site's frontend stored, and (3) reports back
     * which transport worked plus the response bodies it already read —
     * v2.2.4: some New API forks (AgentRouter, bundle-verified) reject
     * session calls unless they also carry the header
     * "New-Api-User: <user id from the stored user object>" — the site's
     * own frontend sends it on every API call, so round 1 (no header)
     * 401s everywhere on such stations. When round 1 reads nothing, the
     * probe waits 1.5 s (the OAuth callback's session-exchange XHR may
     * still be landing), re-scans storage, and retries the data
     * endpoints with the user-id header attached (cookie first, then
     * Bearer). Each hit records whether the header was attached, so the
     * main page can show a granular failure line.
     * the main page consumes those for the first refresh, so a successful
     * login shows real data immediately. If the window is not on the
     * station origin (e.g. still on the OAuth provider), navigate to the
     * station root first and probe when it lands. If the probe never
     * reports (10 s), fall back to the pre-v2.2.3 token-only capture.
     */
    private void captureAndFinish() {
        if (finished || probeStarted || autoCkDone) return;
        if (!"login".equals(mode) || webView == null) {
            saveAcctCookiesIfNeeded();
            finished = true;
            setResult(RESULT_OK, new Intent());
            finish();
            return;
        }
        if (!probeTimeoutScheduled) {
            probeTimeoutScheduled = true;
            handler.postDelayed(new Runnable() {
                @Override public void run() {
                    if (!finished && !probeReported) legacyCaptureAndFinish();
                }
            }, 10000);
        }
        if (probeAfterNav) return; /* a probe navigation is already in flight */
        String cur = webView.getUrl();
        if (sameOrigin(cur)) {
            startProbe();
        } else if (startOrigin.length() > 0) {
            probeAfterNav = true;
            try { webView.loadUrl(startOrigin + "/"); }
            catch (Exception e) { legacyCaptureAndFinish(); }
        } else {
            legacyCaptureAndFinish();
        }
    }

    private void startProbe() {
        if (probeStarted || finished) return;
        probeStarted = true;
        try { webView.evaluateJavascript(PROBE_JS + "(" + JSONObject.quote(sessionNonce) + ")", null); }
        catch (Exception e) { legacyCaptureAndFinish(); }
    }

    private void finishWithProbe() {
        if (finished) return;
        finished = true;
        saveAcctCookiesIfNeeded();
        Intent data = new Intent();
        try {
            if (probeJson != null && probeJson.length() > 0) {
                JSONObject j = new JSONObject(probeJson);
                data.putExtra(RESULT_TOKEN, j.optString("token", ""));
                data.putExtra(RESULT_REFRESH, j.optString("refresh", ""));
                data.putExtra(RESULT_USER, j.optString("user", ""));
                data.putExtra(RESULT_USER_ID, j.optString("userId", ""));
                data.putExtra(RESULT_PROBE, probeJson);
            }
        } catch (Exception ignored) {
        }
        setResult(RESULT_OK, data);
        finish();
    }

    /** Pre-v2.2.3 capture: read only the token keys the site stored. */
    private void legacyCaptureAndFinish() {
        if (finished) return;
        finished = true;
        saveAcctCookiesIfNeeded();
        if (webView == null) {
            setResult(RESULT_OK, new Intent());
            finish();
            return;
        }
        String js = "(function(){try{return JSON.stringify({"
                + "token:localStorage.getItem('auth_token')||'',"
                + "refresh:localStorage.getItem('refresh_token')||'',"
                + "user:localStorage.getItem('auth_user')||''})}catch(e){return ''}})()";
        try {
            webView.evaluateJavascript(js, new ValueCallback<String>() {
                @Override
                public void onReceiveValue(String value) {
                    Intent data = new Intent();
                    try {
                        String raw = value;
                        if (raw != null && raw.length() >= 2 && raw.startsWith("\"")) {
                            raw = new JSONObject("{\"v\":" + raw + "}").getString("v");
                        }
                        if (raw != null && raw.length() > 0) {
                            JSONObject j = new JSONObject(raw);
                            data.putExtra(RESULT_TOKEN, j.optString("token", ""));
                            data.putExtra(RESULT_REFRESH, j.optString("refresh", ""));
                            data.putExtra(RESULT_USER, j.optString("user", ""));
                        }
                    } catch (Exception ignored) {
                    }
                    setResult(RESULT_OK, data);
                    finish();
                }
            });
        } catch (Exception e) {
            setResult(RESULT_OK, new Intent());
            finish();
        }
    }

    /* The probe script. Constraint for test extraction: single quotes only,
       no backslashes, no double quotes inside the JS.
       v2.3.3: scan()'s user-object half is mirrored by
       MainActivity.WEBFETCH_SCAN_USER_JS (runs on every webFetch) —
       keep the two in sync. */
    // ==PROBE-JS-BEGIN==
    private static final String PROBE_JS =
            "(function(__NONCE__){var SINK=window.MuseProbeSink;var reported=false;function report(o){if(reported)return;r"
            + "eported=true;if(SINK){try{SINK.report(__NONCE__,JSON.stringify(o));}catch(e){}}}function ls(k){try{return loca"
            + "lStorage.getItem(k)||'';}catch(e){return '';}}function isUserObj(o,k){if(!o||typeof o!=='object')return false;"
            + "if(k==='auth_user'||k==='user')return true;return !!(o.username!==undefined||o.email!==undefined||o.role!==undefined"
            + "||o.quota!==undefined||o.balance!==undefined||o.aff_code!==undefined||o.display_name!==undefined);}function scan(){var S={token:ls('auth_token'),refresh:"
            + "ls('refresh_token'),userRaw:'',userId:'',bearer:''};var keys=['auth_user','user'];try{for(var i=0;i<"
            + "localStorage.length;i++){var k=localStorage.key(i);if(k&&keys.indexOf(k)<0)keys.push(k);}}catch(e){}"
            + "for(var j=0;j<keys.length;j++){var v=ls(keys[j]);if(!v)continue;var o=null;try{o=JSON.parse(v);}catc"
            + "h(e){}if(o&&typeof o==='object'){if(!S.userId&&isUserObj(o,keys[j])&&o.id!==undefined&&o.id!==null&&o.id!==''&&String(o.id"
            + ")!=='-1'){S.userId=String(o.id);S.userRaw=v;}var tk=o.token||o.access_token||'';if(tk&&!S.bearer)S.b"
            + "earer=String(tk);}}if(!S.userRaw)S.userRaw=ls('auth_user')||ls('user');S.bearer=S.token||ls('access_"
            + "token')||ls('token')||S.bearer||'';return S;}var t0=new Date();t0.setHours(0,0,0,0);var dayStart=Mat"
            + "h.floor(t0.getTime()/1000),nowS=Math.floor(Date.now()/1000);var paths=['/api/status','/api/user/self"
            + "','/api/log/self/stat?type=2&start_timestamp='+dayStart+'&end_timestamp='+nowS,'/api/v1/auth/me','/a"
            + "pi/v1/usage/dashboard/stats'];function isData(p){return p.indexOf('/api/user/self')===0||p.indexOf('"
            + "/api/log/self/stat')===0||p.indexOf('/api/v1/')===0;}function pn(p){var i=p.indexOf('?');return i>=0"
            + "?p.slice(0,i):p;}function attempt(p,tok,uid){var h={};if(tok)h.Authorization='Bearer '+tok;if(uid){h["
            + "'New-Api-User']=uid;h['Veloera-User']=uid;}return fetch(p,{method:'GET',headers:h,credentials:'include'}).then(function(r){"
            + "return r.text().then(function(t){return{path:pn(p),full:p,status:r.status,body:(r.status>=200&&r.sta"
            + "tus<300)?t.slice(0,20000):'',auth:tok?'bearer':'cookie',uid:uid?1:0};});}).catch(function(e){return{"
            + "path:pn(p),full:p,status:0,body:'',auth:tok?'bearer':'cookie',uid:uid?1:0};});}function runAll(){ret"
            + "urn Promise.all(paths.map(function(p){return attempt(p,'','');}));}function runData(tok,uid){return "
            + "Promise.all(paths.filter(isData).map(function(p){return attempt(p,tok,uid);}));}function dataOk(hits"
            + "){return hits.some(function(x){return isData(x.path)&&x.status>=200&&x.status<300;});}function merge"
            + "(base,over){var map={};base.forEach(function(x){map[x.path]=x;});over.forEach(function(x){var old=ma"
            + "p[x.path];if(!old||(x.status>=200&&x.status<300)||!(old.status>=200&&old.status<300))map[x.path]=x;}"
            + ");return paths.map(function(p){return map[pn(p)];}).filter(function(x){return !!x;});}function finis"
            + "h(S,hits,round){var via='';hits.forEach(function(x){if(isData(x.path)&&x.status>=200&&x.status<300){"
            + "if(x.auth==='bearer')via='bearer';else if(!via)via='cookie';}});report({token:S.token,refresh:S.refr"
            + "esh,user:S.userRaw,userId:S.userId,bearer:S.bearer,via:via,round:round,hits:hits});}var S1=scan();ru"
            + "nAll().then(function(h1){if(dataOk(h1)){finish(S1,h1,1);return;}setTimeout(function(){var S2=scan();"
            + "runData('',S2.userId).then(function(h2){var merged=merge(h1,h2);if(dataOk(merged)||!S2.bearer){finis"
            + "h(S2,merged,2);return;}var failed=merged.filter(function(x){return isData(x.path)&&(x.status===401||"
            + "x.status===403);});Promise.all(failed.map(function(x){return attempt(x.full,S2.bearer,S2.userId);}))"
            + ".then(function(h3){finish(S2,merge(merged,h3),2);}).catch(function(e){finish(S2,merged,2);});}).catc"
            + "h(function(e){finish(S2,h1,2);});},1500);}).catch(function(e){var Sx=scan();report({token:Sx.token,r"
            + "efresh:Sx.refresh,user:Sx.userRaw,userId:Sx.userId,bearer:Sx.bearer,via:'',round:0,hits:[]});});setT"
            + "imeout(function(){var Sx=scan();report({token:Sx.token,refresh:Sx.refresh,user:Sx.userRaw,userId:Sx."
            + "userId,bearer:Sx.bearer,via:'',round:0,hits:[]});},9000);})";
    // ==PROBE-JS-END==

    private void cancelAndFinish() {
        if (finished || autoCkDone) return;
        finished = true;
        if (!"login".equals(mode)) {
            saveAcctCookiesIfNeeded();
        }
        setResult(RESULT_CANCELED, new Intent());
        finish();
    }

    @Override
    public void onBackPressed() {
        if (webView != null && webView.canGoBack()) {
            webView.goBack();
        } else {
            cancelAndFinish();
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (webView != null) {
            try { webView.onResume(); } catch (Exception ignored) {}
        }
    }

    @Override
    protected void onPause() {
        if (webView != null) {
            try { webView.onPause(); } catch (Exception ignored) {}
        }
        if (!"login".equals(mode)) {
            saveAcctCookiesIfNeeded();
        }
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        if (activeInstance == this) activeInstance = null;
        if (activeToast != null) { try { activeToast.cancel(); } catch (Exception ignored) {} activeToast = null; }
        handler.removeCallbacksAndMessages(null);
        if (webView != null) {
            try {
                webView.stopLoading();
                if (webView.getParent() instanceof ViewGroup) {
                    ((ViewGroup) webView.getParent()).removeView(webView);
                }
                webView.destroy();
            } catch (Exception ignored) {}
            webView = null;
        }
        super.onDestroy();
    }
}
