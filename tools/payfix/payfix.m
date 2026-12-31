#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <mach-o/dyld.h>
#import <dlfcn.h>
#import <fcntl.h>
#import <unistd.h>
#import <sys/stat.h>
#import <stdatomic.h>
#import <pthread.h>
#import <stdlib.h>
#import <string.h>

static NSString *const kLogPath = @"/private/var/tmp/payfix.log";
static NSString *const kQueueDir = @"/private/var/tmp/hakios_prompt_q";
static NSString *const kAMSErrorDomain = @"AMSErrorDomain";
static const NSInteger kAMSErrorUserCancelled = 6;
static const NSInteger kAMSErrorAuthFailed = 100;
static const NSTimeInterval kPromptTimeoutSec = 180.0;
static const NSTimeInterval kAuthKitTimeoutSec = 120.0;

static atomic_int g_hooks_installed = 0;
static atomic_int g_active_prompts = 0;
static atomic_uint_fast64_t g_req_seq = 0;
static const void *kDialogMetaKey = &kDialogMetaKey;

static pthread_mutex_t g_state_mu = PTHREAD_MUTEX_INITIALIZER;
static NSDictionary *g_last_dialog_meta = nil;
static double g_last_dialog_ts = 0.0;
static NSDictionary *g_last_acct_info = nil;

static IMP orig_encode_request = NULL;
static IMP orig_finance_init = NULL;
static IMP orig_finance_perform = NULL;
static IMP orig_dialog_init = NULL;
static IMP orig_sheet_perform = NULL;
static IMP orig_sheet_inproc = NULL;
static IMP orig_sheet_remote = NULL;
static IMP orig_present_sheet = NULL;
static IMP orig_will_finish = NULL;
static IMP orig_did_finish = NULL;

static dispatch_queue_t g_async_queue = nil;

static void plog(NSString *msg) {
    if (!msg.length) return;
    const char *proc = getprogname() ?: "?";
    NSString *line = [NSString stringWithFormat:@"payfix-v4[%s]: %@\n", proc, msg];
    const char *s = line.UTF8String;
    if (!s) return;
    size_t len = strlen(s);
    (void)write(STDERR_FILENO, s, len);
    int fd = open(kLogPath.UTF8String, O_WRONLY | O_APPEND | O_CREAT, 0666);
    if (fd >= 0) {
        fchmod(fd, 0666);
        (void)write(fd, s, len);
        close(fd);
    }
}

static BOOL is_target_process(void) {
    const char *name = getprogname();
    if (!name) return NO;
    return strcmp(name, "appstored") == 0 || strcmp(name, "AppStore") == 0;
}

static void ensure_queue_dir(void) {
    mkdir(kQueueDir.UTF8String, 0777);
    chmod(kQueueDir.UTF8String, 0777);
}

static NSString *str_prop(id obj, NSString *selName) {
    if (!obj) return nil;
    SEL sel = NSSelectorFromString(selName);
    if (![obj respondsToSelector:sel]) return nil;
    id val = ((id (*)(id, SEL))objc_msgSend)(obj, sel);
    if ([val isKindOfClass:[NSString class]] && ((NSString *)val).length > 0) {
        return (NSString *)val;
    }
    if ([val isKindOfClass:[NSNumber class]]) {
        return [(NSNumber *)val stringValue];
    }
    return nil;
}

static id obj_prop(id obj, NSString *selName) {
    if (!obj) return nil;
    SEL sel = NSSelectorFromString(selName);
    if (![obj respondsToSelector:sel]) return nil;
    return ((id (*)(id, SEL))objc_msgSend)(obj, sel);
}

static BOOL bool_prop(id obj, NSString *selName) {
    if (!obj) return NO;
    SEL sel = NSSelectorFromString(selName);
    if (![obj respondsToSelector:sel]) return NO;
    return ((BOOL (*)(id, SEL))objc_msgSend)(obj, sel);
}

static NSDictionary *extract_account_info(id acct) {
    if (!acct) return nil;
    NSString *uname = str_prop(acct, @"username")
        ?: str_prop(acct, @"accountName")
        ?: str_prop(acct, @"appleID")
        ?: str_prop(acct, @"appleId");
    NSString *alt = str_prop(acct, @"ams_altDSID") ?: str_prop(acct, @"aa_altDSID") ?: str_prop(acct, @"altDSID");
    NSString *dsid = str_prop(acct, @"ams_DSID") ?: str_prop(acct, @"dsid") ?: str_prop(acct, @"DSID");
    if (!uname.length && !alt.length && !dsid.length) return nil;
    NSMutableDictionary *d = [NSMutableDictionary dictionary];
    if (uname.length) d[@"username"] = uname;
    if (alt.length) d[@"altDSID"] = alt;
    if (dsid.length) d[@"dsid"] = dsid;
    return d;
}

static NSDictionary *resolve_account_info(id sheetTask, id purchaseInfo, id taskInfo) {
    NSMutableArray *candidates = [NSMutableArray array];
    id req = obj_prop(sheetTask, @"request");
    id reqAcct = obj_prop(req, @"account");
    if (reqAcct) [candidates addObject:reqAcct];

    for (id obj in @[purchaseInfo ?: [NSNull null], taskInfo ?: [NSNull null]]) {
        if (obj == [NSNull null]) continue;
        id acct = obj_prop(obj, @"account");
        if (acct) [candidates addObject:acct];
        [candidates addObject:obj];
    }
    for (id target in candidates) {
        NSDictionary *info = extract_account_info(target);
        if (info[@"username"]) return info;
    }

    pthread_mutex_lock(&g_state_mu);
    NSDictionary *cached = g_last_acct_info;
    pthread_mutex_unlock(&g_state_mu);
    if (cached[@"username"]) return cached;

    dlopen("/System/Library/Frameworks/Accounts.framework/Accounts", RTLD_LAZY);
    Class storeCls = NSClassFromString(@"ACAccountStore");
    if (storeCls && [storeCls respondsToSelector:NSSelectorFromString(@"defaultStore")]) {
        id store = ((id (*)(id, SEL))objc_msgSend)(storeCls, NSSelectorFromString(@"defaultStore"));
        for (NSString *tid in @[@"com.apple.account.iTunesStore", @"com.apple.account.AppleAccount"]) {
            SEL typeSel = NSSelectorFromString(@"accountTypeWithAccountTypeIdentifier:");
            SEL listSel = NSSelectorFromString(@"accountsWithAccountType:");
            if (![store respondsToSelector:typeSel] || ![store respondsToSelector:listSel]) continue;
            id acctType = ((id (*)(id, SEL, id))objc_msgSend)(store, typeSel, tid);
            if (!acctType) continue;
            NSArray *accts = ((id (*)(id, SEL, id))objc_msgSend)(store, listSel, acctType);
            if (![accts isKindOfClass:[NSArray class]]) continue;
            NSDictionary *fallback = nil;
            for (id acct in accts) {
                NSDictionary *info = extract_account_info(acct);
                if (!info[@"username"]) continue;
                if (bool_prop(acct, @"isActive")) return info;
                if (!fallback) fallback = info;
            }
            if (fallback) return fallback;
        }
    }
    return @{@"username": @"Apple 账户"};
}

static NSString *clean_dialog_text(id rawObj, NSString *appleID) {
    if (![rawObj isKindOfClass:[NSString class]]) return @"";
    NSString *s = (NSString *)rawObj;
    if (s.length == 0) return @"";
    NSString *acct = appleID.length ? appleID : @"Apple 账户";
    s = [s stringByReplacingOccurrencesOfString:@"%%appleId%%" withString:acct];
    s = [s stringByReplacingOccurrencesOfString:@"%%appleID%%" withString:acct];
    s = [s stringByReplacingOccurrencesOfString:@"%%appleid%%" withString:acct];
    s = [s stringByReplacingOccurrencesOfString:@"%appleId%" withString:acct];
    s = [s stringByReplacingOccurrencesOfString:@"%appleID%" withString:acct];
    NSRegularExpression *reDouble = [NSRegularExpression regularExpressionWithPattern:@"%%image_[^%]*%%" options:0 error:nil];
    if (reDouble) s = [reDouble stringByReplacingMatchesInString:s options:0 range:NSMakeRange(0, s.length) withTemplate:@""];
    NSRegularExpression *reSingle = [NSRegularExpression regularExpressionWithPattern:@"%image_[^%]*%" options:0 error:nil];
    if (reSingle) s = [reSingle stringByReplacingMatchesInString:s options:0 range:NSMakeRange(0, s.length) withTemplate:@""];
    return [s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
}

static NSDictionary *extract_dialog_meta(NSDictionary *dict, NSString *appleID) {
    NSDictionary *dialog = [dict[@"dialog"] isKindOfClass:[NSDictionary class]] ? dict[@"dialog"] : nil;
    if (!dialog) {
        return @{
            @"cancel": @"取消",
            @"ok": @"好",
            @"title": @"使用 Apple 账户登录",
            @"body": @"",
            @"appleID": appleID ?: @"Apple 账户"
        };
    }
    NSString *cancel = clean_dialog_text(dialog[@"cancelButtonString"], appleID);
    NSString *ok = clean_dialog_text(dialog[@"okButtonString"], appleID);
    NSString *title = clean_dialog_text(dialog[@"message"], appleID);
    NSMutableArray<NSString *> *lines = [NSMutableArray array];
    NSString *explanation = clean_dialog_text(dialog[@"explanation"], appleID);
    if (explanation.length) [lines addObject:explanation];
    NSDictionary *psi = [dialog[@"paymentSheetInfo"] isKindOfClass:[NSDictionary class]] ? dialog[@"paymentSheetInfo"] : nil;
    if (psi) {
        if ([psi[@"title"] isKindOfClass:[NSDictionary class]]) {
            NSString *tv = clean_dialog_text(psi[@"title"][@"value"], appleID);
            if (tv.length) [lines addObject:tv];
        }
        if ([psi[@"salableInfo"] isKindOfClass:[NSArray class]]) {
            for (id item in psi[@"salableInfo"]) {
                NSString *iv = clean_dialog_text(item, appleID);
                if (iv.length) [lines addObject:iv];
            }
        }
        if ([psi[@"flexList"] isKindOfClass:[NSArray class]]) {
            for (id item in psi[@"flexList"]) {
                if ([item isKindOfClass:[NSDictionary class]]) {
                    NSString *fv = clean_dialog_text(item[@"value"], appleID);
                    if (fv.length) [lines addObject:fv];
                }
            }
        }
    }
    return @{
        @"cancel": cancel.length ? cancel : @"取消",
        @"ok": ok.length ? ok : @"好",
        @"title": title.length ? title : @"使用 Apple 账户登录",
        @"body": [lines componentsJoinedByString:@"\n"],
        @"appleID": appleID ?: @"Apple 账户"
    };
}

static void finish_promise_with_error(id promise, NSInteger code, NSString *desc) {
    if (!promise) return;
    NSError *err = [NSError errorWithDomain:kAMSErrorDomain
                                       code:code
                                   userInfo:@{NSLocalizedDescriptionKey: desc ?: @"Payment authorization failed"}];
    SEL finErrSel = NSSelectorFromString(@"finishWithError:");
    if ([promise respondsToSelector:finErrSel]) {
        ((void (*)(id, SEL, id))objc_msgSend)(promise, finErrSel, err);
    }
}

static void finish_promise_with_nserror(id promise, NSError *err) {
    if (!promise) return;
    if (!err) {
        finish_promise_with_error(promise, kAMSErrorAuthFailed, @"Authentication failed");
        return;
    }
    SEL finErrSel = NSSelectorFromString(@"finishWithError:");
    if ([promise respondsToSelector:finErrSel]) {
        ((void (*)(id, SEL, id))objc_msgSend)(promise, finErrSel, err);
    }
}

static id build_sheet_result(id state, NSDictionary *akResults) {
    Class resCls = NSClassFromString(@"AMSPaymentSheetResult");
    if (!resCls) return nil;
    id res = [[resCls alloc] init];
    if (!res) return nil;

    NSString *pet = str_prop(state, @"passwordEquivalentToken");
    if (!pet.length) {
        for (NSString *k in @[@"AKPasswordEquivalentToken", @"AKAuthenticationPasswordEquivalentToken", @"AKPassword", @"AKRawPassword"]) {
            id v = akResults[k];
            if ([v isKindOfClass:[NSString class]] && ((NSString *)v).length > 0) {
                pet = (NSString *)v;
                break;
            }
        }
    }
    if (pet.length && [res respondsToSelector:NSSelectorFromString(@"setPasswordEquivalentToken:")]) {
        ((void (*)(id, SEL, id))objc_msgSend)(res, NSSelectorFromString(@"setPasswordEquivalentToken:"), pet);
    }
    id sig = obj_prop(state, @"signatureResult");
    if (sig && [res respondsToSelector:NSSelectorFromString(@"setSignatureResult:")]) {
        ((void (*)(id, SEL, id))objc_msgSend)(res, NSSelectorFromString(@"setSignatureResult:"), sig);
    }
    id ptok = obj_prop(state, @"paymentToken");
    if (ptok && [res respondsToSelector:NSSelectorFromString(@"setPaymentToken:")]) {
        ((void (*)(id, SEL, id))objc_msgSend)(res, NSSelectorFromString(@"setPaymentToken:"), ptok);
    }
    id delTok = obj_prop(state, @"delegateAuthenticateToken");
    if (delTok && [res respondsToSelector:NSSelectorFromString(@"setDelegateAuthenticateToken:")]) {
        ((void (*)(id, SEL, id))objc_msgSend)(res, NSSelectorFromString(@"setDelegateAuthenticateToken:"), delTok);
    }
    plog([NSString stringWithFormat:@"built AMSPaymentSheetResult hasPET=%d hasSig=%d hasPTok=%d hasDel=%d",
          pet.length > 0, sig != nil, ptok != nil, delTok != nil]);
    return res;
}

static void complete_payment_sheet_after_auth(NSString *reqId, id strongTask, NSDictionary *akResults) {
    id state = obj_prop(strongTask, @"state");
    id psPromise = obj_prop(strongTask, @"paymentSheetPromise");
    BOOL didAuth = bool_prop(state, @"didAuthorizePayment");
    BOOL hasStatePET = str_prop(state, @"passwordEquivalentToken").length > 0;
    BOOL hasStateSig = obj_prop(state, @"signatureResult") != nil;
    id stateErr = obj_prop(state, @"error");
    BOOL finishedBefore = bool_prop(psPromise, @"isFinished");

    plog([NSString stringWithFormat:@"req=%@ post-auth state=%s didAuth=%d statePET=%d stateSig=%d stateErr=%@ psPromise=%p finished=%d",
          reqId, state ? class_getName(object_getClass(state)) : "(nil)",
          didAuth, hasStatePET, hasStateSig,
          stateErr ? [stateErr description] : @"nil",
          (__bridge void *)psPromise, finishedBefore]);

    /* Ensure state reflects successful authorization before triggering didFinish so AMS does not treat it as cancel. */
    if (state) {
        if (!didAuth && [state respondsToSelector:NSSelectorFromString(@"setDidAuthorizePayment:")]) {
            ((void (*)(id, SEL, BOOL))objc_msgSend)(state, NSSelectorFromString(@"setDidAuthorizePayment:"), YES);
            didAuth = YES;
            plog([NSString stringWithFormat:@"req=%@ set state.didAuthorizePayment=YES", reqId]);
        }
        if (!hasStatePET && [state respondsToSelector:NSSelectorFromString(@"setPasswordEquivalentToken:")]) {
            for (NSString *k in @[@"AKPasswordEquivalentToken", @"AKAuthenticationPasswordEquivalentToken", @"AKPassword", @"AKRawPassword"]) {
                id v = akResults[k];
                if ([v isKindOfClass:[NSString class]] && ((NSString *)v).length > 0) {
                    ((void (*)(id, SEL, id))objc_msgSend)(state, NSSelectorFromString(@"setPasswordEquivalentToken:"), v);
                    hasStatePET = YES;
                    plog([NSString stringWithFormat:@"req=%@ populated state.passwordEquivalentToken from %@", reqId, k]);
                    break;
                }
            }
        }
    }

    /* 1. Trigger stock dismissal completion handler (which reads self.state and resolves self.paymentSheetPromise!) */
    if (!finishedBefore && orig_did_finish) {
        plog([NSString stringWithFormat:@"req=%@ invoking orig paymentAuthorizationControllerDidFinish:", reqId]);
        ((void (*)(id, SEL, id))orig_did_finish)(strongTask, NSSelectorFromString(@"paymentAuthorizationControllerDidFinish:"), nil);
        usleep(250000);
    }

    BOOL finishedAfterDid = bool_prop(psPromise, @"isFinished");
    plog([NSString stringWithFormat:@"req=%@ after orig_did_finish psPromise finished=%d", reqId, finishedAfterDid]);

    /* 2. If still not finished, try _didDismissPaymentAuthorizationController: */
    if (!finishedAfterDid && [strongTask respondsToSelector:NSSelectorFromString(@"_didDismissPaymentAuthorizationController:")]) {
        plog([NSString stringWithFormat:@"req=%@ invoking _didDismissPaymentAuthorizationController:", reqId]);
        ((void (*)(id, SEL, id))objc_msgSend)(strongTask, NSSelectorFromString(@"_didDismissPaymentAuthorizationController:"), nil);
        usleep(250000);
    }

    BOOL finishedAfterDismiss = bool_prop(psPromise, @"isFinished");
    plog([NSString stringWithFormat:@"req=%@ after _didDismiss psPromise finished=%d", reqId, finishedAfterDismiss]);

    /* 3. Final guarantee: if paymentSheetPromise is STILL pending, build AMSPaymentSheetResult directly and finish it! */
    if (!finishedAfterDismiss && psPromise) {
        id sheetRes = build_sheet_result(state, akResults);
        if (sheetRes && [psPromise respondsToSelector:NSSelectorFromString(@"finishWithResult:")]) {
            plog([NSString stringWithFormat:@"req=%@ finishing psPromise directly with AMSPaymentSheetResult", reqId]);
            ((void (*)(id, SEL, id))objc_msgSend)(psPromise, NSSelectorFromString(@"finishWithResult:"), sheetRes);
        } else {
            plog([NSString stringWithFormat:@"req=%@ failed to construct AMSPaymentSheetResult", reqId]);
            finish_promise_with_error(psPromise, kAMSErrorAuthFailed, @"Failed to build payment sheet result");
        }
    }
}

static id hook_encode_request(id self, SEL _cmd) {
    id info = obj_prop(self, @"purchaseInfo");
    if (info) {
        id acct = obj_prop(info, @"account");
        NSDictionary *ai = extract_account_info(acct ?: info);
        if (ai[@"username"]) {
            pthread_mutex_lock(&g_state_mu);
            g_last_acct_info = [ai copy];
            pthread_mutex_unlock(&g_state_mu);
        }
        plog([NSString stringWithFormat:@"encodeRequest captured acct=%d has_alt=%d has_dsid=%d",
              ai[@"username"] != nil, ai[@"altDSID"] != nil, ai[@"dsid"] != nil]);
    }
    return orig_encode_request ? ((id (*)(id, SEL))orig_encode_request)(self, _cmd) : nil;
}

typedef __attribute__((ns_returns_retained)) id (*finance_init_fn)(__attribute__((ns_consumed)) id, SEL, id, BOOL, BOOL, BOOL, id);
typedef __attribute__((ns_returns_retained)) id (*dialog_init_fn)(__attribute__((ns_consumed)) id, SEL, id, NSInteger, id);

__attribute__((ns_returns_retained))
static id hook_finance_init(__attribute__((ns_consumed)) id self, SEL _cmd, id dict, BOOL a, BOOL b, BOOL c, id taskInfo) {
    id newDict = dict;
    NSDictionary *meta = nil;
    if ([dict isKindOfClass:[NSDictionary class]]) {
        NSDictionary *d = (NSDictionary *)dict;
        NSDictionary *ai = resolve_account_info(nil, nil, taskInfo);
        NSString *appleID = ai[@"username"] ?: @"Apple 账户";
        meta = extract_dialog_meta(d, appleID);
        plog([NSString stringWithFormat:@"finance_init confOnly=%d delAuth=%d bioSig=%d title=%@",
              a, b, c, meta[@"title"]]);

        NSDictionary *dialog = [d[@"dialog"] isKindOfClass:[NSDictionary class]] ? d[@"dialog"] : nil;
        NSDictionary *okAction = dialog && [dialog[@"okButtonAction"] isKindOfClass:[NSDictionary class]] ? dialog[@"okButtonAction"] : nil;
        NSString *bps = okAction && [okAction[@"buyParams"] isKindOfClass:[NSString class]] ? okAction[@"buyParams"] : nil;
        if (bps && [bps rangeOfString:@"hasConfirmedPaymentSheet="].location == NSNotFound) {
            NSMutableDictionary *md = [d mutableCopy];
            NSMutableDictionary *mdialog = [dialog mutableCopy];
            NSMutableDictionary *mok = [okAction mutableCopy];
            NSString *uuid = [[NSUUID UUID] UUIDString].lowercaseString;
            NSString *updatedBps = [NSString stringWithFormat:@"%@&hasBeenAuthedForBuy=true&hasConfirmedPaymentSheet=true&confirmedPaymentUUID=%@", bps, uuid];
            mok[@"buyParams"] = updatedBps;
            mdialog[@"okButtonAction"] = mok;
            md[@"dialog"] = mdialog;
            newDict = md;
            plog(@"appended confirmation flags to okButtonAction.buyParams");
        }
    }
    id ret = orig_finance_init
        ? ((finance_init_fn)orig_finance_init)(self, _cmd, newDict, a, b, c, taskInfo)
        : nil;
    if (ret && meta) {
        objc_setAssociatedObject(ret, kDialogMetaKey, meta, OBJC_ASSOCIATION_COPY_NONATOMIC);
        id psReq = obj_prop(ret, @"paymentSheetRequest");
        if (psReq) {
            objc_setAssociatedObject(psReq, kDialogMetaKey, meta, OBJC_ASSOCIATION_COPY_NONATOMIC);
        }
        pthread_mutex_lock(&g_state_mu);
        g_last_dialog_meta = [meta copy];
        g_last_dialog_ts = [[NSDate date] timeIntervalSince1970];
        pthread_mutex_unlock(&g_state_mu);
    }
    return ret;
}

static void hook_finance_perform(id self, SEL _cmd, id taskInfo, void (^completion)(id, NSError *)) {
    plog(@"AMSFinancePaymentSheetResponse._performPaymentSheetWithTaskInfo: entered");
    void (^wrapped)(id, NSError *) = ^(id action, NSError *err) {
        plog([NSString stringWithFormat:@"AMSFinancePaymentSheetResponse completed action=%s err=%@:%ld desc=%@",
              action ? class_getName(object_getClass(action)) : "(nil)",
              err.domain ?: @"nil", (long)err.code, err.localizedDescription ?: @""]);
        if (completion) completion(action, err);
    };
    if (orig_finance_perform) {
        ((void (*)(id, SEL, id, id))orig_finance_perform)(self, _cmd, taskInfo, wrapped);
    }
}

__attribute__((ns_returns_retained))
static id hook_dialog_init(__attribute__((ns_consumed)) id self, SEL _cmd, id dict, NSInteger kind, id taskInfo) {
    if ([dict isKindOfClass:[NSDictionary class]]) {
        NSDictionary *d = (NSDictionary *)dict;
        NSDictionary *dialog = [d[@"dialog"] isKindOfClass:[NSDictionary class]] ? d[@"dialog"] : nil;
        NSString *msg = [dialog[@"message"] isKindOfClass:[NSString class]] ? dialog[@"message"] : @"";
        if (msg.length) {
            plog([NSString stringWithFormat:@"AMSFinanceDialogResponse kind=%ld msg=%@", (long)kind, msg]);
        }
    }
    return orig_dialog_init
        ? ((dialog_init_fn)orig_dialog_init)(self, _cmd, dict, kind, taskInfo)
        : nil;
}

static NSDictionary *wait_for_prompt_response(NSString *reqId, NSDictionary *meta) {
    ensure_queue_dir();
    NSString *reqPath = [kQueueDir stringByAppendingPathComponent:[reqId stringByAppendingString:@".req"]];
    NSString *tmpPath = [reqPath stringByAppendingString:@".tmp"];
    NSString *respPath = [kQueueDir stringByAppendingPathComponent:[reqId stringByAppendingString:@".resp"]];

    NSDictionary *payload = @{
        @"id": reqId,
        @"cancel": meta[@"cancel"] ?: @"取消",
        @"ok": meta[@"ok"] ?: @"好",
        @"title": meta[@"title"] ?: @"使用 Apple 账户登录",
        @"body": meta[@"body"] ?: @"",
        @"secure": @YES,
        @"createdAt": @((long long)([[NSDate date] timeIntervalSince1970]))
    };
    NSError *jsonErr = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:payload options:0 error:&jsonErr];
    if (!data || ![data writeToFile:tmpPath options:0 error:&jsonErr]) {
        plog([NSString stringWithFormat:@"req=%@ write failed: %@", reqId, jsonErr.localizedDescription ?: @""]);
        return @{@"action": @"cancel", @"reason": @"write_error"};
    }
    chmod(tmpPath.UTF8String, 0666);
    if (rename(tmpPath.UTF8String, reqPath.UTF8String) != 0) {
        unlink(tmpPath.UTF8String);
        return @{@"action": @"cancel", @"reason": @"rename_error"};
    }

    plog([NSString stringWithFormat:@"req=%@ enqueued to SpringBoard prompt queue", reqId]);
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:kPromptTimeoutSec];
    while ([deadline timeIntervalSinceNow] > 0) {
        if (access(respPath.UTF8String, R_OK) == 0) {
            NSData *rdata = [NSData dataWithContentsOfFile:respPath];
            unlink(respPath.UTF8String);
            unlink(reqPath.UTF8String);
            if (!rdata.length) return @{@"action": @"cancel", @"reason": @"empty_response"};
            id parsed = [NSJSONSerialization JSONObjectWithData:rdata options:0 error:nil];
            if ([parsed isKindOfClass:[NSDictionary class]]) return (NSDictionary *)parsed;
            return @{@"action": @"cancel", @"reason": @"invalid_response"};
        }
        usleep(120000);
    }
    unlink(reqPath.UTF8String);
    unlink(respPath.UTF8String);
    plog([NSString stringWithFormat:@"req=%@ prompt timed out", reqId]);
    return @{@"action": @"cancel", @"reason": @"timeout"};
}

static void run_authkit_async(NSDictionary *acctInfo, NSString *password, void (^done)(NSDictionary *results, NSError *error)) {
    dlopen("/System/Library/PrivateFrameworks/AuthKit.framework/AuthKit", RTLD_LAZY);
    Class ctxCls = NSClassFromString(@"AKAppleIDAuthenticationContext");
    if (!ctxCls) ctxCls = NSClassFromString(@"AKAppleIDAuthenticationCommandLineContext");
    Class ctlCls = NSClassFromString(@"AKAppleIDAuthenticationController");
    if (!ctxCls || !ctlCls) {
        done(nil, [NSError errorWithDomain:kAMSErrorDomain code:kAMSErrorAuthFailed userInfo:@{NSLocalizedDescriptionKey: @"AuthKit unavailable"}]);
        return;
    }
    id ctx = [[ctxCls alloc] init];
    id ctl = [[ctlCls alloc] init];
    NSString *appleID = acctInfo[@"username"] ?: @"";
    NSString *altDSID = acctInfo[@"altDSID"];
    NSString *dsid = acctInfo[@"dsid"];

    if (appleID.length && [ctx respondsToSelector:NSSelectorFromString(@"setUsername:")])
        ((void (*)(id, SEL, id))objc_msgSend)(ctx, NSSelectorFromString(@"setUsername:"), appleID);
    if (altDSID.length && [ctx respondsToSelector:NSSelectorFromString(@"setAltDSID:")])
        ((void (*)(id, SEL, id))objc_msgSend)(ctx, NSSelectorFromString(@"setAltDSID:"), altDSID);
    if (dsid.length && [ctx respondsToSelector:NSSelectorFromString(@"setDSID:")])
        ((void (*)(id, SEL, id))objc_msgSend)(ctx, NSSelectorFromString(@"setDSID:"), dsid);
    for (NSString *setter in @[@"_setPassword:", @"setPassword:", @"setRawPassword:"]) {
        SEL s = NSSelectorFromString(setter);
        if ([ctx respondsToSelector:s]) { ((void (*)(id, SEL, id))objc_msgSend)(ctx, s, password); break; }
    }
    if ([ctx respondsToSelector:NSSelectorFromString(@"setServiceType:")])
        ((void (*)(id, SEL, NSInteger))objc_msgSend)(ctx, NSSelectorFromString(@"setServiceType:"), 2);
    if ([ctx respondsToSelector:NSSelectorFromString(@"setAuthenticationType:")])
        ((void (*)(id, SEL, NSUInteger))objc_msgSend)(ctx, NSSelectorFromString(@"setAuthenticationType:"), 2);
    if ([ctx respondsToSelector:NSSelectorFromString(@"setIsUsernameEditable:")])
        ((void (*)(id, SEL, BOOL))objc_msgSend)(ctx, NSSelectorFromString(@"setIsUsernameEditable:"), NO);
    if ([ctx respondsToSelector:NSSelectorFromString(@"setShouldAllowAppleIDCreation:")])
        ((void (*)(id, SEL, BOOL))objc_msgSend)(ctx, NSSelectorFromString(@"setShouldAllowAppleIDCreation:"), NO);
    if ([ctx respondsToSelector:NSSelectorFromString(@"setShouldOfferSecurityUpgrade:")])
        ((void (*)(id, SEL, BOOL))objc_msgSend)(ctx, NSSelectorFromString(@"setShouldOfferSecurityUpgrade:"), NO);
    if ([ctx respondsToSelector:NSSelectorFromString(@"setSupportsPiggybacking:")])
        ((void (*)(id, SEL, BOOL))objc_msgSend)(ctx, NSSelectorFromString(@"setSupportsPiggybacking:"), NO);
    if ([ctx respondsToSelector:NSSelectorFromString(@"setIsEphemeral:")])
        ((void (*)(id, SEL, BOOL))objc_msgSend)(ctx, NSSelectorFromString(@"setIsEphemeral:"), NO);
    if ([ctx respondsToSelector:NSSelectorFromString(@"setShouldPreventInteractiveAuth:")])
        ((void (*)(id, SEL, BOOL))objc_msgSend)(ctx, NSSelectorFromString(@"setShouldPreventInteractiveAuth:"), YES);
    if ([ctx respondsToSelector:NSSelectorFromString(@"setReason:")])
        ((void (*)(id, SEL, id))objc_msgSend)(ctx, NSSelectorFromString(@"setReason:"), @"App Store purchase authorization");

    SEL authSel = NSSelectorFromString(@"authenticateWithContext:completion:");
    if (![ctl respondsToSelector:authSel]) {
        done(nil, [NSError errorWithDomain:kAMSErrorDomain code:kAMSErrorAuthFailed userInfo:@{NSLocalizedDescriptionKey: @"authenticateWithContext missing"}]);
        return;
    }

    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block NSDictionary *outResults = nil;
    __block NSError *outError = nil;
    void (^completion)(id, NSError *) = ^(id results, NSError *error) {
        if ([results isKindOfClass:[NSDictionary class]]) outResults = [(NSDictionary *)results copy];
        outError = error;
        dispatch_semaphore_signal(sem);
    };
    ((void (*)(id, SEL, id, id))objc_msgSend)(ctl, authSel, ctx, completion);

    long waitRes = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(kAuthKitTimeoutSec * NSEC_PER_SEC)));
    if (waitRes != 0) {
        done(nil, [NSError errorWithDomain:kAMSErrorDomain code:kAMSErrorAuthFailed userInfo:@{NSLocalizedDescriptionKey: @"AuthKit timed out"}]);
        return;
    }
    done(outResults, outError);
}

static id hook_sheet_perform(id self, SEL _cmd) {
    plog(@"AMSPaymentSheetTask.perform entered");
    id p = orig_sheet_perform ? ((id (*)(id, SEL))orig_sheet_perform)(self, _cmd) : nil;
    if (p && [p respondsToSelector:NSSelectorFromString(@"addFinishBlock:")]) {
        void (^cb)(id, NSError *) = ^(id res, NSError *err) {
            plog([NSString stringWithFormat:@"AMSPaymentSheetTask.perform finished res=%s err=%@:%ld",
                  res ? class_getName(object_getClass(res)) : "(nil)",
                  err.domain ?: @"nil", (long)err.code]);
        };
        ((void (*)(id, SEL, id))objc_msgSend)(p, NSSelectorFromString(@"addFinishBlock:"), cb);
    }
    return p;
}

static id hook_sheet_inproc(id self, SEL _cmd) {
    plog(@"AMSPaymentSheetTask._performInProcessTask entered");
    return orig_sheet_inproc ? ((id (*)(id, SEL))orig_sheet_inproc)(self, _cmd) : nil;
}

static id hook_sheet_remote(id self, SEL _cmd) {
    plog(@"AMSPaymentSheetTask._performRemoteTask entered -> redirecting to in-process");
    if (orig_sheet_inproc) {
        return ((id (*)(id, SEL))orig_sheet_inproc)(self, NSSelectorFromString(@"_performInProcessTask"));
    }
    return orig_sheet_remote ? ((id (*)(id, SEL))orig_sheet_remote)(self, _cmd) : nil;
}

static void hook_will_finish(id self, SEL _cmd, id controller, id error) {
    if (atomic_load(&g_active_prompts) > 0) {
        plog(@"willFinishWithError suppressed (active intercepted prompt)");
        return;
    }
    if (orig_will_finish) ((void (*)(id, SEL, id, id))orig_will_finish)(self, _cmd, controller, error);
}

static void hook_did_finish(id self, SEL _cmd, id controller) {
    if (atomic_load(&g_active_prompts) > 0) {
        plog(@"didFinish suppressed (active intercepted prompt)");
        return;
    }
    if (orig_did_finish) ((void (*)(id, SEL, id))orig_did_finish)(self, _cmd, controller);
}

/*
 * _presentPaymentSheetWithPaymentRequest: returns AMSPromise<NSNumber *> (@YES = sheet presented).
 * The ACTUAL purchase flow awaits self.paymentSheetPromise (AMSMutablePromise<AMSPaymentSheetResult *>),
 * which is resolved by paymentAuthorizationControllerDidFinish: after _authorizePaymentWithAuthKitResults:.
 */
static id hook_present_sheet(id self, SEL _cmd, id request) {
    (void)_cmd; (void)request;
    Class promiseCls = NSClassFromString(@"AMSMutablePromise");
    if (!promiseCls) {
        plog(@"AMSMutablePromise missing; falling back to original");
        return orig_present_sheet ? ((id (*)(id, SEL, id))orig_present_sheet)(self, _cmd, request) : nil;
    }

    /* Return @YES immediately for presentation status; self.paymentSheetPromise carries the actual sheet result! */
    id presentPromise = [[promiseCls alloc] init];
    if ([presentPromise respondsToSelector:NSSelectorFromString(@"finishWithResult:")]) {
        ((void (*)(id, SEL, id))objc_msgSend)(presentPromise, NSSelectorFromString(@"finishWithResult:"), @YES);
    }

    id purchaseInfo = obj_prop(self, @"purchaseInfo");
    id amsReq = obj_prop(self, @"request");
    id psPromise = obj_prop(self, @"paymentSheetPromise");

    NSDictionary *meta = amsReq ? objc_getAssociatedObject(amsReq, kDialogMetaKey) : nil;
    if (!meta) {
        pthread_mutex_lock(&g_state_mu);
        if (g_last_dialog_meta && ([[NSDate date] timeIntervalSince1970] - g_last_dialog_ts) < 60.0) {
            meta = g_last_dialog_meta;
        }
        pthread_mutex_unlock(&g_state_mu);
    }

    NSDictionary *acctInfo = resolve_account_info(self, purchaseInfo, nil);
    NSString *appleID = acctInfo[@"username"] ?: meta[@"appleID"] ?: @"Apple 账户";
    if (!meta) {
        meta = @{
            @"cancel": @"取消",
            @"ok": @"好",
            @"title": @"使用 Apple 账户登录",
            @"body": [NSString stringWithFormat:@"输入“%@”的密码以授权 App Store 下载。", appleID],
            @"appleID": appleID
        };
    }

    uint64_t seq = atomic_fetch_add(&g_req_seq, 1) + 1;
    NSString *reqId = [NSString stringWithFormat:@"%lld_%d_%llu",
                       (long long)([[NSDate date] timeIntervalSince1970] * 1000.0),
                       getpid(),
                       (unsigned long long)seq];

    atomic_fetch_add(&g_active_prompts, 1);
    plog([NSString stringWithFormat:@"present_sheet req=%@ meta_title=%@ psPromise=%p",
          reqId, meta[@"title"], (__bridge void *)psPromise]);

    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        g_async_queue = dispatch_queue_create("com.annibale.payfix.async", DISPATCH_QUEUE_CONCURRENT);
    });

    id strongTask = self;
    dispatch_async(g_async_queue, ^{
        @autoreleasepool {
            NSDictionary *resp = wait_for_prompt_response(reqId, meta);
            NSString *action = [resp[@"action"] isKindOfClass:[NSString class]] ? resp[@"action"] : @"cancel";
            id curPsPromise = obj_prop(strongTask, @"paymentSheetPromise");
            if (![action isEqualToString:@"confirm"]) {
                plog([NSString stringWithFormat:@"req=%@ cancelled (%@)", reqId, resp[@"reason"] ?: @"user"]);
                atomic_fetch_sub(&g_active_prompts, 1);
                finish_promise_with_error(curPsPromise, kAMSErrorUserCancelled, @"User canceled payment authorization");
                return;
            }
            NSString *pw = [resp[@"password"] isKindOfClass:[NSString class]] ? resp[@"password"] : @"";
            if (pw.length == 0) {
                plog([NSString stringWithFormat:@"req=%@ empty password", reqId]);
                atomic_fetch_sub(&g_active_prompts, 1);
                finish_promise_with_error(curPsPromise, kAMSErrorAuthFailed, @"Empty Apple Account password");
                return;
            }
            plog([NSString stringWithFormat:@"req=%@ confirmed (pw_len=%lu), starting AuthKit", reqId, (unsigned long)pw.length]);
            run_authkit_async(acctInfo, pw, ^(NSDictionary *results, NSError *error) {
                id targetPromise = obj_prop(strongTask, @"paymentSheetPromise");
                if (error || !results) {
                    NSError *under = error.userInfo[NSUnderlyingErrorKey];
                    plog([NSString stringWithFormat:@"req=%@ AuthKit failed domain=%@ code=%ld desc=%@ under=%@:%ld",
                          reqId, error.domain ?: @"(nil)", (long)error.code,
                          error.localizedDescription ?: @"",
                          under.domain ?: @"", (long)under.code]);
                    atomic_fetch_sub(&g_active_prompts, 1);
                    finish_promise_with_nserror(targetPromise, error);
                    return;
                }
                plog([NSString stringWithFormat:@"req=%@ AuthKit OK (keys=%lu), calling _authorizePaymentWithAuthKitResults:",
                      reqId, (unsigned long)results.count]);

                SEL authMethod = NSSelectorFromString(@"_authorizePaymentWithAuthKitResults:");
                if (![strongTask respondsToSelector:authMethod]) {
                    atomic_fetch_sub(&g_active_prompts, 1);
                    complete_payment_sheet_after_auth(reqId, strongTask, results);
                    return;
                }
                id authPromise = ((id (*)(id, SEL, id))objc_msgSend)(strongTask, authMethod, results);
                if (authPromise && [authPromise respondsToSelector:NSSelectorFromString(@"addFinishBlock:")]) {
                    void (^cb)(id, NSError *) = ^(id authRes, NSError *authErr) {
                        plog([NSString stringWithFormat:@"req=%@ _authorizePayment finished res=%@ err=%@:%ld",
                              reqId, authRes ? [authRes description] : @"nil",
                              authErr.domain ?: @"nil", (long)authErr.code]);
                        atomic_fetch_sub(&g_active_prompts, 1);
                        if (authErr) {
                            finish_promise_with_nserror(obj_prop(strongTask, @"paymentSheetPromise"), authErr);
                        } else {
                            complete_payment_sheet_after_auth(reqId, strongTask, results);
                        }
                    };
                    ((void (*)(id, SEL, id))objc_msgSend)(authPromise, NSSelectorFromString(@"addFinishBlock:"), cb);
                } else {
                    atomic_fetch_sub(&g_active_prompts, 1);
                    complete_payment_sheet_after_auth(reqId, strongTask, results);
                }
            });
        }
    });

    return presentPromise;
}

static void install_hooks_if_ready(void) {
    if (atomic_load(&g_hooks_installed)) return;
    Class encCls = NSClassFromString(@"AMSPurchaseRequestEncoder");
    Class sheetCls = NSClassFromString(@"AMSPaymentSheetTask");
    if (!encCls || !sheetCls) return;

    int expected = 0;
    if (!atomic_compare_exchange_strong(&g_hooks_installed, &expected, 1)) return;

    ensure_queue_dir();
    plog([NSString stringWithFormat:@"installing hooks pid=%d", getpid()]);

    Method mEnc = class_getInstanceMethod(encCls, NSSelectorFromString(@"encodeRequest"));
    if (mEnc) orig_encode_request = method_setImplementation(mEnc, (IMP)hook_encode_request);

    Class fCls = NSClassFromString(@"AMSFinancePaymentSheetResponse");
    if (fCls) {
        Method mF = class_getInstanceMethod(fCls, NSSelectorFromString(@"initWithResponseDictionary:confirmationOnly:delegateAuthenticationRequired:biometricSignatureRequired:taskInfo:"));
        if (mF) orig_finance_init = method_setImplementation(mF, (IMP)hook_finance_init);
        Method mFP = class_getInstanceMethod(fCls, NSSelectorFromString(@"_performPaymentSheetWithTaskInfo:completionHandler:"));
        if (mFP) orig_finance_perform = method_setImplementation(mFP, (IMP)hook_finance_perform);
    }

    Class dCls = NSClassFromString(@"AMSFinanceDialogResponse");
    if (dCls) {
        Method mD = class_getInstanceMethod(dCls, NSSelectorFromString(@"initWithResponseDictionary:kind:taskInfo:"));
        if (mD) orig_dialog_init = method_setImplementation(mD, (IMP)hook_dialog_init);
    }

    Method mPerf = class_getInstanceMethod(sheetCls, NSSelectorFromString(@"perform"));
    if (mPerf) orig_sheet_perform = method_setImplementation(mPerf, (IMP)hook_sheet_perform);
    Method mIn = class_getInstanceMethod(sheetCls, NSSelectorFromString(@"_performInProcessTask"));
    if (mIn) orig_sheet_inproc = method_setImplementation(mIn, (IMP)hook_sheet_inproc);
    Method mRem = class_getInstanceMethod(sheetCls, NSSelectorFromString(@"_performRemoteTask"));
    if (mRem) orig_sheet_remote = method_setImplementation(mRem, (IMP)hook_sheet_remote);

    Method mPresent = class_getInstanceMethod(sheetCls, NSSelectorFromString(@"_presentPaymentSheetWithPaymentRequest:"));
    if (mPresent) orig_present_sheet = method_setImplementation(mPresent, (IMP)hook_present_sheet);
    Method mWill = class_getInstanceMethod(sheetCls, NSSelectorFromString(@"paymentAuthorizationController:willFinishWithError:"));
    if (mWill) orig_will_finish = method_setImplementation(mWill, (IMP)hook_will_finish);
    Method mDid = class_getInstanceMethod(sheetCls, NSSelectorFromString(@"paymentAuthorizationControllerDidFinish:"));
    if (mDid) orig_did_finish = method_setImplementation(mDid, (IMP)hook_did_finish);

    plog([NSString stringWithFormat:@"hooks ready (enc=%d fin=%d finP=%d perf=%d in=%d rem=%d pres=%d did=%d)",
          orig_encode_request != NULL, orig_finance_init != NULL, orig_finance_perform != NULL,
          orig_sheet_perform != NULL, orig_sheet_inproc != NULL, orig_sheet_remote != NULL,
          orig_present_sheet != NULL, orig_did_finish != NULL]);
}

static void on_image_added(const struct mach_header *mh, intptr_t slide) {
    (void)mh; (void)slide;
    if (!atomic_load(&g_hooks_installed)) {
        install_hooks_if_ready();
    }
}

__attribute__((constructor))
static void payfix_init(void) {
    if (!is_target_process()) return;
    plog([NSString stringWithFormat:@"init pid=%d", getpid()]);
    _dyld_register_func_for_add_image(on_image_added);
    install_hooks_if_ready();
}
