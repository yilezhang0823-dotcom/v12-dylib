#import "V12Direct.h"
#import <Security/Security.h>
#import <objc/runtime.h>
#include <errno.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

NSErrorDomain const V12DirectErrorDomain = @"V12Direct";

static NSString *const V12ServerPreference = @"V12Direct.LastServerAddress";
static NSString *const V12UsernamePreference = @"V12Direct.LastUsername";
static NSString *const V12DomainsPreference = @"V12Direct.TargetDomains";
static NSString *const V12HandledPropertyKey = @"V12Direct.HandledRequest";

static NSArray<NSString *> *V12DefaultTargetDomains(void) {
    return @[
        @"prod-game-danke.lezuan.net",
        @"prod-game.survivorio.com",
    ];
}

static NSError *V12Error(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:V12DirectErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: message}];
}

static NSURL *V12Origin(NSString *address) {
    NSString *trimmed = [address stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (trimmed.length == 0) {
        return nil;
    }
    NSString *candidate = [trimmed rangeOfString:@"://"].location == NSNotFound
                              ? [@"http://" stringByAppendingString:trimmed]
                              : trimmed;
    NSURLComponents *parts = [NSURLComponents componentsWithString:candidate];
    NSString *scheme = parts.scheme.lowercaseString;
    if ((![scheme isEqualToString:@"http"] && ![scheme isEqualToString:@"https"]) ||
        parts.host.length == 0 ||
        parts.user || parts.password || parts.query || parts.fragment ||
        (parts.path.length && ![parts.path isEqualToString:@"/"]) ||
        (parts.port && (parts.port.integerValue < 1 || parts.port.integerValue > 65535))) {
        return nil;
    }
    parts.scheme = scheme;
    parts.path = @"";
    return parts.URL;
}

static NSArray<NSString *> *V12NormalizeDomains(id value) {
    if (![value isKindOfClass:NSArray.class]) {
        return nil;
    }
    NSMutableArray<NSString *> *result = [NSMutableArray array];
    NSMutableSet<NSString *> *seen = [NSMutableSet set];
    NSCharacterSet *whitespace = NSCharacterSet.whitespaceAndNewlineCharacterSet;
    for (id item in (NSArray *)value) {
        if (![item isKindOfClass:NSString.class]) {
            continue;
        }
        NSString *cleaned = [[(NSString *)item stringByTrimmingCharactersInSet:whitespace] lowercaseString];
        while ([cleaned hasSuffix:@"."]) {
            cleaned = [cleaned substringToIndex:cleaned.length - 1];
        }
        if (cleaned.length == 0 || [cleaned rangeOfCharacterFromSet:whitespace].location != NSNotFound) {
            continue;
        }
        if (![seen containsObject:cleaned]) {
            [seen addObject:cleaned];
            [result addObject:cleaned];
        }
    }
    return result.count > 0 ? [result copy] : nil;
}

static BOOL V12HostMatchesPattern(NSString *host, NSString *pattern) {
    if (host.length == 0 || pattern.length == 0) {
        return NO;
    }
    NSString *normalizedHost = host.lowercaseString;
    while ([normalizedHost hasSuffix:@"."]) {
        normalizedHost = [normalizedHost substringToIndex:normalizedHost.length - 1];
    }
    NSString *normalizedPattern = pattern.lowercaseString;
    while ([normalizedPattern hasSuffix:@"."]) {
        normalizedPattern = [normalizedPattern substringToIndex:normalizedPattern.length - 1];
    }
    if ([normalizedPattern hasPrefix:@"*."]) {
        NSString *suffix = [normalizedPattern substringFromIndex:2];
        if (suffix.length == 0) {
            return NO;
        }
        if ([normalizedHost isEqualToString:suffix]) {
            return YES;
        }
        NSString *dottedSuffix = [@"." stringByAppendingString:suffix];
        return [normalizedHost hasSuffix:dottedSuffix];
    }
    return [normalizedHost isEqualToString:normalizedPattern];
}

static BOOL V12ValidToken(id value) {
    if (![value isKindOfClass:NSString.class] || [(NSString *)value length] != 43) {
        return NO;
    }
    NSString *alphabet = @"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
    NSCharacterSet *invalid = [NSCharacterSet characterSetWithCharactersInString:alphabet].invertedSet;
    return [(NSString *)value rangeOfCharacterFromSet:invalid].location == NSNotFound;
}

static NSDictionary *V12KeychainQuery(void) {
    return @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: @"V12Direct.ClientSession",
        (__bridge id)kSecAttrAccount: @"ActiveSession",
    };
}

static NSDictionary *V12LoadSession(void) {
    NSMutableDictionary *query = [V12KeychainQuery() mutableCopy];
    query[(__bridge id)kSecReturnData] = @YES;
    CFTypeRef result = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)query, &result) != errSecSuccess) {
        return nil;
    }
    NSData *data = CFBridgingRelease(result);
    id record = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
    if (![record isKindOfClass:NSDictionary.class] ||
        ![record[@"server"] isKindOfClass:NSString.class] || !V12Origin(record[@"server"]) ||
        !V12ValidToken(record[@"token"]) || ![record[@"expires_at"] isKindOfClass:NSNumber.class]) {
        return nil;
    }
    return record;
}

static OSStatus V12SaveSession(NSDictionary *record) {
    NSData *data = [NSJSONSerialization dataWithJSONObject:record options:0 error:NULL];
    if (!data) {
        return errSecParam;
    }
    NSDictionary *changes = @{
        (__bridge id)kSecValueData: data,
        (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
    };
    NSDictionary *query = V12KeychainQuery();
    OSStatus status = SecItemUpdate((__bridge CFDictionaryRef)query, (__bridge CFDictionaryRef)changes);
    if (status == errSecItemNotFound) {
        NSMutableDictionary *item = [query mutableCopy];
        [item addEntriesFromDictionary:changes];
        status = SecItemAdd((__bridge CFDictionaryRef)item, NULL);
    }
    return status;
}

static NSMutableURLRequest *V12Request(NSURL *origin, NSString *path, NSString *contentType, NSData *body) {
    NSURLComponents *parts = [NSURLComponents componentsWithURL:origin resolvingAgainstBaseURL:NO];
    parts.path = path;
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:parts.URL
                                                           cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                       timeoutInterval:15];
    request.HTTPMethod = @"POST";
    request.HTTPBody = body;
    [request setValue:contentType forHTTPHeaderField:@"Content-Type"];
    [NSURLProtocol setProperty:@YES forKey:V12HandledPropertyKey inRequest:request];
    return request;
}

static NSError *V12HTTPError(NSURLResponse *response, BOOL isLogin) {
    if (![response isKindOfClass:NSHTTPURLResponse.class]) {
        return V12Error(V12DirectErrorInvalidResponse, @"服务端没有返回有效的 HTTP 响应。");
    }
    NSHTTPURLResponse *http = (NSHTTPURLResponse *)response;
    if (http.statusCode == 200) {
        return nil;
    }
    if (http.statusCode == 401) {
        return V12Error(401, isLogin ? @"用户名或密码错误。" : @"登录已失效，请重新登录。");
    }
    NSString *message = [NSString stringWithFormat:@"服务端返回 HTTP %ld。", (long)http.statusCode];
    if (http.statusCode == 429) {
        NSString *retry = [http valueForHTTPHeaderField:@"Retry-After"];
        if (retry.length) {
            return [NSError errorWithDomain:V12DirectErrorDomain
                                       code:429
                                   userInfo:@{
                                       NSLocalizedDescriptionKey: @"登录请求过多，请稍后重试。",
                                       @"Retry-After": retry,
                                   }];
        }
    }
    return V12Error(http.statusCode, message);
}

static BOOL V12PacketMatches(NSData *packet, uint16_t messageType) {
    if (packet.length < 6 || packet.length > 1024 * 1024 || !messageType || messageType == UINT16_MAX) {
        return NO;
    }
    const uint8_t *bytes = packet.bytes;
    uint16_t identifier = (uint16_t)bytes[0] | ((uint16_t)bytes[1] << 8);
    uint32_t payloadLength = (uint32_t)bytes[2] | ((uint32_t)bytes[3] << 8) |
                             ((uint32_t)bytes[4] << 16) | ((uint32_t)bytes[5] << 24);
    return identifier == messageType && payloadLength == packet.length - 6;
}

static NSData *V12ReadStreamData(NSInputStream *stream) {
    if (!stream) {
        return nil;
    }
    NSMutableData *result = [NSMutableData data];
    uint8_t buffer[8192];
    [stream open];
    for (;;) {
        NSInteger readCount = [stream read:buffer maxLength:sizeof(buffer)];
        if (readCount > 0) {
            [result appendBytes:buffer length:(NSUInteger)readCount];
        } else {
            break;
        }
    }
    [stream close];
    return result;
}

static NSData *V12DecodeChunkedBody(NSData *rawBody) {
    const uint8_t *bytes = rawBody.bytes;
    NSUInteger length = rawBody.length;
    NSUInteger pos = 0;
    NSMutableData *decoded = [NSMutableData dataWithCapacity:length];

    while (pos < length) {
        NSUInteger lineEnd = pos;
        BOOL foundCRLF = NO;
        while (lineEnd + 1 < length) {
            if (bytes[lineEnd] == '\r' && bytes[lineEnd + 1] == '\n') {
                foundCRLF = YES;
                break;
            }
            lineEnd++;
        }
        if (!foundCRLF) {
            break;
        }
        NSString *sizeLine = [[NSString alloc] initWithBytes:bytes + pos
                                                      length:(lineEnd - pos)
                                                    encoding:NSASCIIStringEncoding];
        if (!sizeLine) {
            break;
        }
        NSRange semi = [sizeLine rangeOfString:@";"];
        if (semi.location != NSNotFound) {
            sizeLine = [sizeLine substringToIndex:semi.location];
        }
        sizeLine = [sizeLine stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        unsigned long long chunkSize = 0;
        NSScanner *scanner = [NSScanner scannerWithString:sizeLine];
        if (![scanner scanHexLongLong:&chunkSize]) {
            break;
        }
        pos = lineEnd + 2;
        if (chunkSize == 0) {
            break;
        }
        if (chunkSize > (unsigned long long)(length - pos)) {
            [decoded appendBytes:bytes + pos length:(length - pos)];
            break;
        }
        [decoded appendBytes:bytes + pos length:(NSUInteger)chunkSize];
        pos += (NSUInteger)chunkSize;
        if (pos + 1 < length && bytes[pos] == '\r' && bytes[pos + 1] == '\n') {
            pos += 2;
        }
    }
    return decoded;
}

static void V12PerformPlainHTTPRequest(NSURLRequest *request,
                                       void (^completion)(NSData * _Nullable data,
                                                          NSURLResponse * _Nullable response,
                                                          NSError * _Nullable error)) {
    NSURL *url = request.URL;
    NSString *host = url.host;
    if (host.length == 0) {
        completion(nil, nil, V12Error(V12DirectErrorInvalidServer, @"缺少有效的 HTTP 主机地址。"));
        return;
    }
    NSInteger portNumber = url.port ? url.port.integerValue : 80;
    NSString *portString = [NSString stringWithFormat:@"%ld", (long)portNumber];
    NSString *method = request.HTTPMethod.length ? request.HTTPMethod : @"GET";
    NSData *body = request.HTTPBody ?: V12ReadStreamData(request.HTTPBodyStream);
    NSDictionary<NSString *, NSString *> *headers = request.allHTTPHeaderFields ?: @{};
    NSTimeInterval timeout = request.timeoutInterval > 0 ? request.timeoutInterval : 15.0;

    NSURLComponents *components = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO];
    NSString *path = components.percentEncodedPath.length ? components.percentEncodedPath : @"/";
    NSString *target = components.percentEncodedQuery.length
                           ? [NSString stringWithFormat:@"%@?%@", path, components.percentEncodedQuery]
                           : path;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        struct addrinfo hints;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;

        struct addrinfo *res = NULL;
        int gai = getaddrinfo(host.UTF8String, portString.UTF8String, &hints, &res);
        if (gai != 0 || !res) {
            NSString *msg = [NSString stringWithFormat:@"无法解析服务器地址 %@。", host];
            completion(nil, nil, [NSError errorWithDomain:NSURLErrorDomain
                                                     code:NSURLErrorCannotFindHost
                                                 userInfo:@{NSLocalizedDescriptionKey: msg}]);
            return;
        }

        int fd = -1;
        int lastErrno = 0;
        for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
            fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
            if (fd < 0) {
                lastErrno = errno;
                continue;
            }
            int noSigPipe = 1;
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, sizeof(noSigPipe));
            struct timeval tv;
            tv.tv_sec = (long)timeout;
            tv.tv_usec = (int)((timeout - (long)timeout) * 1000000.0);
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

            if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
                break;
            }
            lastErrno = errno;
            close(fd);
            fd = -1;
        }
        freeaddrinfo(res);

        if (fd < 0) {
            NSString *msg = [NSString stringWithFormat:@"无法连接到 %@:%ld (errno=%d)。", host, (long)portNumber, lastErrno];
            completion(nil, nil, [NSError errorWithDomain:NSURLErrorDomain
                                                     code:NSURLErrorCannotConnectToHost
                                                 userInfo:@{NSLocalizedDescriptionKey: msg}]);
            return;
        }

        NSMutableString *head = [NSMutableString stringWithFormat:@"%@ %@ HTTP/1.1\r\n", method, target];
        NSString *hostHeader = (portNumber == 80)
                                   ? host
                                   : [NSString stringWithFormat:@"%@:%ld", host, (long)portNumber];
        [head appendFormat:@"Host: %@\r\n", hostHeader];
        [head appendString:@"Connection: close\r\n"];

        for (NSString *key in headers) {
            NSString *lower = key.lowercaseString;
            if ([lower isEqualToString:@"host"] ||
                [lower isEqualToString:@"connection"] ||
                [lower isEqualToString:@"content-length"] ||
                [lower isEqualToString:@"accept-encoding"]) {
                continue;
            }
            [head appendFormat:@"%@: %@\r\n", key, headers[key]];
        }
        [head appendString:@"Accept-Encoding: identity\r\n"];
        if (body.length > 0 || [method isEqualToString:@"POST"] || [method isEqualToString:@"PUT"]) {
            [head appendFormat:@"Content-Length: %lu\r\n", (unsigned long)body.length];
        }
        [head appendString:@"\r\n"];

        NSMutableData *wireRequest = [[head dataUsingEncoding:NSUTF8StringEncoding] mutableCopy];
        if (body.length > 0) {
            [wireRequest appendData:body];
        }

        const uint8_t *sendPtr = wireRequest.bytes;
        size_t totalToSend = wireRequest.length;
        size_t totalSent = 0;
        while (totalSent < totalToSend) {
            ssize_t written = send(fd, sendPtr + totalSent, totalToSend - totalSent, 0);
            if (written < 0) {
                if (errno == EINTR) {
                    continue;
                }
                close(fd);
                completion(nil, nil, [NSError errorWithDomain:NSURLErrorDomain
                                                         code:NSURLErrorNetworkConnectionLost
                                                     userInfo:@{NSLocalizedDescriptionKey: @"发送 HTTP 请求失败。"}]);
                return;
            }
            if (written == 0) {
                break;
            }
            totalSent += (size_t)written;
        }

        NSMutableData *rawResponse = [NSMutableData data];
        uint8_t recvBuf[8192];
        for (;;) {
            ssize_t n = recv(fd, recvBuf, sizeof(recvBuf), 0);
            if (n > 0) {
                [rawResponse appendBytes:recvBuf length:(NSUInteger)n];
            } else if (n == 0) {
                break;
            } else {
                if (errno == EINTR) {
                    continue;
                }
                close(fd);
                completion(nil, nil, [NSError errorWithDomain:NSURLErrorDomain
                                                         code:NSURLErrorTimedOut
                                                     userInfo:@{NSLocalizedDescriptionKey: @"读取 HTTP 响应超时或中断。"}]);
                return;
            }
        }
        close(fd);

        NSData *separator = [@"\r\n\r\n" dataUsingEncoding:NSASCIIStringEncoding];
        NSRange headerEnd = [rawResponse rangeOfData:separator options:0 range:NSMakeRange(0, rawResponse.length)];
        if (headerEnd.location == NSNotFound) {
            completion(nil, nil, V12Error(V12DirectErrorInvalidResponse, @"服务端返回了无效的 HTTP 响应。"));
            return;
        }

        NSString *headerText = [[NSString alloc] initWithData:[rawResponse subdataWithRange:NSMakeRange(0, headerEnd.location)]
                                                     encoding:NSISOLatin1StringEncoding];
        NSArray<NSString *> *lines = [headerText componentsSeparatedByString:@"\r\n"];
        if (lines.count == 0) {
            completion(nil, nil, V12Error(V12DirectErrorInvalidResponse, @"服务端响应缺少状态行。"));
            return;
        }

        NSArray<NSString *> *statusParts = [lines[0] componentsSeparatedByString:@" "];
        if (statusParts.count < 2) {
            completion(nil, nil, V12Error(V12DirectErrorInvalidResponse, @"服务端 HTTP 状态行格式错误。"));
            return;
        }
        NSString *httpVersion = statusParts[0];
        NSInteger statusCode = statusParts[1].integerValue;

        NSMutableDictionary<NSString *, NSString *> *respHeaders = [NSMutableDictionary dictionary];
        BOOL isChunked = NO;
        for (NSUInteger i = 1; i < lines.count; i++) {
            NSString *line = lines[i];
            NSRange colon = [line rangeOfString:@":"];
            if (colon.location == NSNotFound) {
                continue;
            }
            NSString *name = [[line substringToIndex:colon.location]
                stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
            NSString *val = [[line substringFromIndex:colon.location + 1]
                stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
            if (name.length > 0) {
                respHeaders[name] = val;
                if ([name.lowercaseString isEqualToString:@"transfer-encoding"] &&
                    [val.lowercaseString containsString:@"chunked"]) {
                    isChunked = YES;
                }
            }
        }

        NSUInteger bodyStart = headerEnd.location + separator.length;
        NSData *respBody = [rawResponse subdataWithRange:NSMakeRange(bodyStart, rawResponse.length - bodyStart)];
        if (isChunked) {
            respBody = V12DecodeChunkedBody(respBody);
        }

        NSHTTPURLResponse *httpResponse = [[NSHTTPURLResponse alloc] initWithURL:url
                                                                      statusCode:statusCode
                                                                     HTTPVersion:httpVersion
                                                                    headerFields:respHeaders];
        completion(respBody, httpResponse, nil);
    });
}

static NSURLSessionDataTask *V12ExecuteRequest(NSURLSession *session,
                                              NSURLRequest *request,
                                              void (^completion)(NSData * _Nullable data,
                                                                 NSURLResponse * _Nullable response,
                                                                 NSError * _Nullable error)) {
    NSURLRequest *finalRequest = request;
    if (![NSURLProtocol propertyForKey:V12HandledPropertyKey inRequest:request]) {
        NSMutableURLRequest *mutableCopy = [request mutableCopy];
        [NSURLProtocol setProperty:@YES forKey:V12HandledPropertyKey inRequest:mutableCopy];
        finalRequest = mutableCopy;
    }

    NSURLSessionDataTask *task = [session dataTaskWithRequest:finalRequest
                                            completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        if (error &&
            [finalRequest.URL.scheme.lowercaseString isEqualToString:@"http"] &&
            [error.domain isEqualToString:NSURLErrorDomain] &&
            error.code == NSURLErrorAppTransportSecurityRequiresSecureConnection) {
            V12PerformPlainHTTPRequest(finalRequest, completion);
            return;
        }
        completion(data, response, error);
    }];
    [task resume];
    return task;
}

static UIViewController *V12TopViewController(void) {
    UIWindow *targetWindow = nil;
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (![scene isKindOfClass:UIWindowScene.class]) {
            continue;
        }
        UIWindowScene *windowScene = (UIWindowScene *)scene;
        for (UIWindow *window in windowScene.windows) {
            if (window.isHidden || !window.rootViewController) {
                continue;
            }
            if (window.isKeyWindow) {
                targetWindow = window;
                break;
            }
            if (!targetWindow) {
                targetWindow = window;
            }
        }
        if (targetWindow.isKeyWindow) {
            break;
        }
    }
    UIViewController *top = targetWindow.rootViewController;
    while (top.presentedViewController && !top.presentedViewController.isBeingDismissed) {
        top = top.presentedViewController;
    }
    return top;
}

@class V12DirectURLProtocol;

static NSURLSessionConfiguration *V12CreateBypassSessionConfiguration(void) {
    NSURLSessionConfiguration *config = NSURLSessionConfiguration.ephemeralSessionConfiguration;
    config.URLCache = nil;
    config.URLCredentialStorage = nil;
    config.HTTPShouldSetCookies = NO;
    if (config.protocolClasses.count > 0) {
        NSMutableArray<Class> *filtered = [NSMutableArray arrayWithCapacity:config.protocolClasses.count];
        for (Class cls in config.protocolClasses) {
            if (![NSStringFromClass(cls) isEqualToString:@"V12DirectURLProtocol"]) {
                [filtered addObject:cls];
            }
        }
        config.protocolClasses = filtered;
    }
    return config;
}

@interface V12DirectClient ()
@property (nonatomic, strong) NSURLSession *session;
@property (nonatomic, copy, nullable) NSString *defaultServerAddress;
@property (nonatomic, strong, nullable) NSDictionary *sessionRecord;
@property (nonatomic, copy) NSArray<NSString *> *cachedTargetDomains;
@property (nonatomic, copy, nullable) NSString *activeLoginHost;
@property (nonatomic) NSUInteger loginGeneration;
@property (nonatomic) BOOL loginInProgress;
@property (nonatomic) BOOL loginAlertPresented;

- (BOOL)shouldTrustSelfSignedHost:(nullable NSString *)host;
- (BOOL)shouldInterceptHost:(nullable NSString *)host;
- (nullable NSURL *)activeServerOrigin;
- (nullable NSString *)activeBearerToken;
- (void)handleUnauthorizedResponseForToken:(nullable NSString *)usedToken;
- (void)refreshTargetDomainsIfNeeded;
@end

@interface V12DirectSessionDelegate : NSObject <NSURLSessionDelegate, NSURLSessionTaskDelegate>
@property (nonatomic, weak) V12DirectClient *client;
@end

@implementation V12DirectSessionDelegate

- (void)URLSession:(NSURLSession *)session
              task:(NSURLSessionTask *)task
willPerformHTTPRedirection:(NSHTTPURLResponse *)response
        newRequest:(NSURLRequest *)request
 completionHandler:(void (^)(NSURLRequest * _Nullable))completionHandler {
    // 禁止自动跨源重定向，避免密码或 Bearer token 泄漏。
    completionHandler(nil);
}

- (void)URLSession:(NSURLSession *)session
didReceiveChallenge:(NSURLAuthenticationChallenge *)challenge
 completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition, NSURLCredential * _Nullable))completionHandler {
    NSURLProtectionSpace *space = challenge.protectionSpace;
    if ([space.authenticationMethod isEqualToString:NSURLAuthenticationMethodServerTrust] &&
        space.serverTrust != NULL &&
        [self.client shouldTrustSelfSignedHost:space.host]) {
        NSURLCredential *credential = [NSURLCredential credentialForTrust:space.serverTrust];
        completionHandler(NSURLSessionAuthChallengeUseCredential, credential);
        return;
    }
    completionHandler(NSURLSessionAuthChallengePerformDefaultHandling, nil);
}

@end

@interface V12DirectURLProtocol : NSURLProtocol
@property (nonatomic, strong) NSURLSessionDataTask *activeTask;
@property (nonatomic) BOOL stopped;
@end

@implementation V12DirectURLProtocol

+ (BOOL)canInitWithRequest:(NSURLRequest *)request {
    if ([NSURLProtocol propertyForKey:V12HandledPropertyKey inRequest:request]) {
        return NO;
    }
    NSString *scheme = request.URL.scheme.lowercaseString;
    if (![scheme isEqualToString:@"http"] && ![scheme isEqualToString:@"https"]) {
        return NO;
    }
    V12DirectClient *client = [V12DirectClient sharedClient];
    if (![client activeServerOrigin]) {
        return NO;
    }
    return [client shouldInterceptHost:request.URL.host];
}

+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request {
    return request;
}

- (void)startLoading {
    V12DirectClient *client = [V12DirectClient sharedClient];
    NSURL *origin = [client activeServerOrigin];
    if (!origin) {
        [self.client URLProtocol:self
                didFailWithError:V12Error(V12DirectErrorInvalidServer, @"尚未配置有效的私服地址。")];
        return;
    }

    NSMutableURLRequest *forwarded = [self.request mutableCopy];
    [NSURLProtocol setProperty:@YES forKey:V12HandledPropertyKey inRequest:forwarded];

    NSURLComponents *originParts = [NSURLComponents componentsWithURL:origin resolvingAgainstBaseURL:NO];
    NSURLComponents *reqParts = [NSURLComponents componentsWithURL:self.request.URL resolvingAgainstBaseURL:NO];
    reqParts.scheme = originParts.scheme;
    reqParts.host = originParts.host;
    reqParts.port = originParts.port;

    NSDictionary<NSString *, NSString *> *origHeaders = self.request.allHTTPHeaderFields ?: @{};
    BOOL hasDxxType = NO;
    NSMutableArray<NSString *> *hostHeaderKeys = [NSMutableArray array];
    for (NSString *key in origHeaders) {
        NSString *lower = key.lowercaseString;
        if ([lower isEqualToString:@"dxxtype"] && origHeaders[key].length > 0) {
            hasDxxType = YES;
        } else if ([lower isEqualToString:@"host"]) {
            [hostHeaderKeys addObject:key];
        }
    }
    for (NSString *hostKey in hostHeaderKeys) {
        [forwarded setValue:nil forHTTPHeaderField:hostKey];
    }

    if (hasDxxType) {
        reqParts.path = @"/dispatch";
    }
    if (reqParts.URL) {
        forwarded.URL = reqParts.URL;
    }

    if (!forwarded.HTTPBody && self.request.HTTPBodyStream) {
        forwarded.HTTPBody = V12ReadStreamData(self.request.HTTPBodyStream);
        forwarded.HTTPBodyStream = nil;
    }

    NSString *token = [client activeBearerToken];
    if (token.length > 0) {
        [forwarded setValue:[NSString stringWithFormat:@"Bearer %@", token]
         forHTTPHeaderField:@"Authorization"];
    }

    NSURLSessionDataTask *task =
        V12ExecuteRequest(client.session, forwarded, ^(NSData *data, NSURLResponse *response, NSError *error) {
        @synchronized (self) {
            if (self.stopped) {
                return;
            }
            self.activeTask = nil;
        }
        if (error) {
            [self.client URLProtocol:self didFailWithError:error];
            return;
        }
        if ([response isKindOfClass:NSHTTPURLResponse.class]) {
            NSHTTPURLResponse *http = (NSHTTPURLResponse *)response;
            if (http.statusCode == 401) {
                [client handleUnauthorizedResponseForToken:token];
            }
        }
        if (response) {
            [self.client URLProtocol:self
                  didReceiveResponse:response
                  cacheStoragePolicy:NSURLCacheStorageNotAllowed];
        }
        if (data.length > 0) {
            [self.client URLProtocol:self didLoadData:data];
        }
        [self.client URLProtocolDidFinishLoading:self];
    });
    @synchronized (self) {
        if (self.stopped) {
            [task cancel];
        } else {
            self.activeTask = task;
        }
    }
}

- (void)stopLoading {
    @synchronized (self) {
        self.stopped = YES;
        [self.activeTask cancel];
        self.activeTask = nil;
    }
}

@end

@implementation NSURLSessionConfiguration (V12DirectSwizzle)

+ (NSURLSessionConfiguration *)v12_defaultSessionConfiguration {
    NSURLSessionConfiguration *config = [self v12_defaultSessionConfiguration];
    [self v12_injectProtocolIntoConfiguration:config];
    return config;
}

+ (NSURLSessionConfiguration *)v12_ephemeralSessionConfiguration {
    NSURLSessionConfiguration *config = [self v12_ephemeralSessionConfiguration];
    [self v12_injectProtocolIntoConfiguration:config];
    return config;
}

+ (void)v12_injectProtocolIntoConfiguration:(NSURLSessionConfiguration *)config {
    if (!config) {
        return;
    }
    NSMutableArray<Class> *classes = [NSMutableArray arrayWithArray:config.protocolClasses ?: @[]];
    Class protoClass = [V12DirectURLProtocol class];
    [classes removeObject:protoClass];
    [classes insertObject:protoClass atIndex:0];
    config.protocolClasses = classes;
}

@end

@implementation V12DirectClient

+ (instancetype)sharedClient {
    static V12DirectClient *shared = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        shared = [[V12DirectClient alloc] initWithDefaultServerAddress:nil];
    });
    return shared;
}

+ (void)installNetworkInterceptor {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        [NSURLProtocol registerClass:[V12DirectURLProtocol class]];

        Class metaClass = object_getClass([NSURLSessionConfiguration class]);
        SEL pairs[2][2] = {
            {@selector(defaultSessionConfiguration), @selector(v12_defaultSessionConfiguration)},
            {@selector(ephemeralSessionConfiguration), @selector(v12_ephemeralSessionConfiguration)},
        };
        for (NSUInteger i = 0; i < 2; i++) {
            Method orig = class_getClassMethod([NSURLSessionConfiguration class], pairs[i][0]);
            Method swiz = class_getClassMethod([NSURLSessionConfiguration class], pairs[i][1]);
            if (orig && swiz) {
                if (class_addMethod(metaClass,
                                    pairs[i][0],
                                    method_getImplementation(swiz),
                                    method_getTypeEncoding(swiz))) {
                    class_replaceMethod(metaClass,
                                        pairs[i][1],
                                        method_getImplementation(orig),
                                        method_getTypeEncoding(orig));
                } else {
                    method_exchangeImplementations(orig, swiz);
                }
            }
        }
    });
}

- (instancetype)initWithDefaultServerAddress:(NSString *)serverAddress {
    self = [super init];
    if (self) {
        _defaultServerAddress = [serverAddress copy];
        _sessionRecord = V12LoadSession();
        NSArray<NSString *> *savedDomains =
            V12NormalizeDomains([NSUserDefaults.standardUserDefaults arrayForKey:V12DomainsPreference]);
        _cachedTargetDomains = savedDomains ?: V12DefaultTargetDomains();

        V12DirectSessionDelegate *delegate = [V12DirectSessionDelegate new];
        delegate.client = self;
        _session = [NSURLSession sessionWithConfiguration:V12CreateBypassSessionConfiguration()
                                                 delegate:delegate
                                            delegateQueue:nil];
    }
    return self;
}

- (void)dealloc {
    [_session invalidateAndCancel];
}

- (NSString *)serverAddress {
    @synchronized (self) {
        return self.sessionRecord[@"server"]
                   ?: [NSUserDefaults.standardUserDefaults stringForKey:V12ServerPreference]
                   ?: self.defaultServerAddress;
    }
}

- (BOOL)isAuthenticated {
    @synchronized (self) {
        return [self.sessionRecord[@"expires_at"] doubleValue] > NSDate.date.timeIntervalSince1970;
    }
}

- (NSArray<NSString *> *)targetDomains {
    @synchronized (self) {
        return self.cachedTargetDomains ?: V12DefaultTargetDomains();
    }
}

- (NSURL *)activeServerOrigin {
    NSString *addr = self.serverAddress;
    return addr.length ? V12Origin(addr) : nil;
}

- (NSString *)activeBearerToken {
    @synchronized (self) {
        if ([self.sessionRecord[@"expires_at"] doubleValue] <= NSDate.date.timeIntervalSince1970) {
            return nil;
        }
        return self.sessionRecord[@"token"];
    }
}

- (BOOL)shouldTrustSelfSignedHost:(NSString *)host {
    if (host.length == 0) {
        return NO;
    }
    NSString *lowerHost = host.lowercaseString;
    @synchronized (self) {
        if (self.activeLoginHost.length > 0 && [self.activeLoginHost.lowercaseString isEqualToString:lowerHost]) {
            return YES;
        }
        NSString *savedServer = self.sessionRecord[@"server"]
                                    ?: [NSUserDefaults.standardUserDefaults stringForKey:V12ServerPreference]
                                    ?: self.defaultServerAddress;
        NSURL *origin = savedServer.length ? V12Origin(savedServer) : nil;
        if (origin.host.length > 0 && [origin.host.lowercaseString isEqualToString:lowerHost]) {
            return YES;
        }
    }
    return NO;
}

- (BOOL)shouldInterceptHost:(NSString *)host {
    if (host.length == 0) {
        return NO;
    }
    NSURL *origin = [self activeServerOrigin];
    if (origin.host.length > 0 && [origin.host.lowercaseString isEqualToString:host.lowercaseString]) {
        return NO;
    }
    NSArray<NSString *> *domains = self.targetDomains;
    for (NSString *pattern in domains) {
        if (V12HostMatchesPattern(host, pattern)) {
            return YES;
        }
    }
    return NO;
}

- (void)handleUnauthorizedResponseForToken:(NSString *)usedToken {
    dispatch_async(dispatch_get_main_queue(), ^{
        BOOL shouldClear = NO;
        @synchronized (self) {
            NSString *currentToken = self.sessionRecord[@"token"];
            if (usedToken.length == 0 || [currentToken isEqualToString:usedToken]) {
                self.sessionRecord = nil;
                shouldClear = YES;
            }
        }
        if (shouldClear) {
            SecItemDelete((__bridge CFDictionaryRef)V12KeychainQuery());
            [self presentLoginIfNeededWithReason:@"登录已失效（HTTP 401），请重新登录。" force:YES];
        }
    });
}

- (void)presentLoginIfNeededWithReason:(NSString *)reason force:(BOOL)force {
    [self presentLoginIfNeededWithReason:reason force:force retryCount:0];
}

- (void)presentLoginIfNeededWithReason:(NSString *)reason force:(BOOL)force retryCount:(NSUInteger)retryCount {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!force && self.isAuthenticated) {
            return;
        }
        if (self.loginAlertPresented || self.loginInProgress) {
            return;
        }
        UIViewController *presenter = V12TopViewController();
        if (!presenter || [presenter isKindOfClass:UIAlertController.class]) {
            if (retryCount < 20) {
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                               dispatch_get_main_queue(), ^{
                    [self presentLoginIfNeededWithReason:reason force:force retryCount:retryCount + 1];
                });
            }
            return;
        }
        [self presentLoginFromViewController:presenter
                                     message:reason
                                  completion:^(NSError * _Nullable error) {
            if (!error) {
                return;
            }
            if ([error.domain isEqualToString:NSURLErrorDomain] && error.code == NSURLErrorCancelled) {
                return;
            }
            [self presentErrorAlertWithMessage:error.localizedDescription ?: @"登录失败，请重试。"];
        }];
    });
}

- (void)presentErrorAlertWithMessage:(NSString *)message {
    UIViewController *presenter = V12TopViewController();
    if (!presenter || [presenter isKindOfClass:UIAlertController.class]) {
        return;
    }
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"登录失败"
                                                                   message:message
                                                            preferredStyle:UIAlertControllerStyleAlert];
    __weak typeof(self) weakSelf = self;
    [alert addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"重试"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
        [weakSelf presentLoginIfNeededWithReason:nil force:YES];
    }]];
    [presenter presentViewController:alert animated:YES completion:nil];
}

- (void)presentLoginFromViewController:(UIViewController *)presenter
                            completion:(V12DirectLoginCompletion)completion {
    [self presentLoginFromViewController:presenter message:nil completion:completion];
}

- (void)presentLoginFromViewController:(UIViewController *)presenter
                               message:(nullable NSString *)message
                            completion:(V12DirectLoginCompletion)completion {
    NSString *displayMessage = message.length
                                   ? message
                                   : @"输入你的 v12 服务器地址（支持 HTTP / HTTPS 自签名）和私服账号。";
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"连接 V12 服务器"
                                                                   message:displayMessage
                                                            preferredStyle:UIAlertControllerStyleAlert];
    NSString *lastServer = self.serverAddress;
    NSString *lastUsername = [NSUserDefaults.standardUserDefaults stringForKey:V12UsernamePreference];

    [alert addTextFieldWithConfigurationHandler:^(UITextField *field) {
        field.placeholder = @"http://192.168.1.10:8082 或 https://域名:8082";
        field.keyboardType = UIKeyboardTypeURL;
        field.autocapitalizationType = UITextAutocapitalizationTypeNone;
        field.autocorrectionType = UITextAutocorrectionTypeNo;
        field.clearButtonMode = UITextFieldViewModeWhileEditing;
        field.text = lastServer;
    }];
    [alert addTextFieldWithConfigurationHandler:^(UITextField *field) {
        field.placeholder = @"用户名";
        field.textContentType = UITextContentTypeUsername;
        field.autocapitalizationType = UITextAutocapitalizationTypeNone;
        field.autocorrectionType = UITextAutocorrectionTypeNo;
        field.text = lastUsername;
    }];
    [alert addTextFieldWithConfigurationHandler:^(UITextField *field) {
        field.placeholder = @"密码";
        field.textContentType = UITextContentTypePassword;
        field.secureTextEntry = YES;
    }];

    self.loginAlertPresented = YES;
    __weak UIAlertController *weakAlert = alert;
    __weak typeof(self) weakSelf = self;

    [alert addAction:[UIAlertAction actionWithTitle:@"取消"
                                              style:UIAlertActionStyleCancel
                                            handler:^(UIAlertAction *action) {
        weakSelf.loginAlertPresented = NO;
        completion([NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorCancelled userInfo:nil]);
    }]];
    [alert addAction:[UIAlertAction actionWithTitle:@"登录"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
        weakSelf.loginAlertPresented = NO;
        NSArray<UITextField *> *fields = weakAlert.textFields;
        NSString *serverText = fields.count > 0 ? (fields[0].text ?: @"") : @"";
        NSString *usernameText = fields.count > 1 ? (fields[1].text ?: @"") : @"";
        NSString *passwordText = fields.count > 2 ? (fields[2].text ?: @"") : @"";
        if (fields.count > 2) {
            fields[2].text = @"";
        }
        [weakSelf loginWithServerAddress:serverText
                                username:usernameText
                                password:passwordText
                              completion:completion];
    }]];
    [presenter presentViewController:alert animated:YES completion:nil];
}

- (void)loginWithServerAddress:(NSString *)serverAddress
                      username:(NSString *)username
                      password:(NSString *)password
                    completion:(V12DirectLoginCompletion)completion {
    NSURL *origin = V12Origin(serverAddress);
    if (!origin) {
        completion(V12Error(V12DirectErrorInvalidServer, @"请输入有效的 HTTP 或 HTTPS 服务器地址，可包含端口，路径留空。"));
        return;
    }
    [NSUserDefaults.standardUserDefaults setObject:origin.absoluteString forKey:V12ServerPreference];

    NSString *trimmedUser = [username stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (trimmedUser.length == 0 || password.length == 0) {
        completion(V12Error(V12DirectErrorInvalidInput, @"请填写用户名和密码。"));
        return;
    }
    if (self.loginInProgress) {
        completion(V12Error(V12DirectErrorLoginInProgress, @"登录正在进行。"));
        return;
    }
    NSError *encodeError = nil;
    NSData *body = [NSJSONSerialization dataWithJSONObject:@{@"username": trimmedUser, @"password": password}
                                                   options:0
                                                     error:&encodeError];
    if (!body) {
        completion(encodeError);
        return;
    }

    self.loginInProgress = YES;
    @synchronized (self) {
        self.activeLoginHost = origin.host;
    }
    NSUInteger generation = ++self.loginGeneration;
    NSURLRequest *request = V12Request(origin, @"/api/login", @"application/json", body);

    V12ExecuteRequest(self.session, request, ^(NSData *data, NSURLResponse *response, NSError *error) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (generation != self.loginGeneration) {
                completion([NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorCancelled userInfo:nil]);
                return;
            }
            self.loginInProgress = NO;
            @synchronized (self) {
                self.activeLoginHost = nil;
            }
            NSError *requestError = error ?: V12HTTPError(response, YES);
            if (requestError) {
                completion(requestError);
                return;
            }
            id json = data.length ? [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL] : nil;
            NSDictionary *reply = [json isKindOfClass:NSDictionary.class] ? json : nil;
            NSString *type = [reply[@"token_type"] isKindOfClass:NSString.class] ? reply[@"token_type"] : nil;
            NSNumber *expiry = [reply[@"expires_at"] isKindOfClass:NSNumber.class] ? reply[@"expires_at"] : nil;
            if (![type isEqualToString:@"Bearer"] || !V12ValidToken(reply[@"token"]) ||
                expiry.doubleValue <= NSDate.date.timeIntervalSince1970) {
                completion(V12Error(V12DirectErrorInvalidResponse, @"登录响应缺少有效的 token 或过期时间。"));
                return;
            }

            NSArray<NSString *> *serverDomains = V12NormalizeDomains(reply[@"target_domains"]);
            NSDictionary *record = @{
                @"server": origin.absoluteString,
                @"token": reply[@"token"],
                @"expires_at": expiry,
            };
            OSStatus status = V12SaveSession(record);
            if (status != errSecSuccess) {
                completion(V12Error(V12DirectErrorKeychain, @"无法写入钥匙串，请解锁设备后重试。"));
                return;
            }
            @synchronized (self) {
                self.sessionRecord = record;
                if (serverDomains.count > 0) {
                    self.cachedTargetDomains = serverDomains;
                }
            }
            [NSUserDefaults.standardUserDefaults setObject:origin.absoluteString forKey:V12ServerPreference];
            [NSUserDefaults.standardUserDefaults setObject:trimmedUser forKey:V12UsernamePreference];
            if (serverDomains.count > 0) {
                [NSUserDefaults.standardUserDefaults setObject:serverDomains forKey:V12DomainsPreference];
            }
            completion(nil);
        });
    });
}

- (void)sendPacket:(NSData *)packet messageType:(uint16_t)messageType completion:(V12DirectPacketCompletion)completion {
    NSDictionary *record = nil;
    @synchronized (self) {
        record = self.sessionRecord;
    }
    if (!self.isAuthenticated || !record) {
        completion(nil, V12Error(V12DirectErrorNotAuthenticated, @"请先登录。"));
        return;
    }
    if (!V12PacketMatches(packet, messageType)) {
        completion(nil, V12Error(V12DirectErrorInvalidInput, @"游戏包的消息号或长度无效。"));
        return;
    }
    NSURL *origin = V12Origin(record[@"server"]);
    if (!origin) {
        completion(nil, V12Error(V12DirectErrorInvalidServer, @"已保存的服务器地址无效。"));
        return;
    }
    NSString *token = record[@"token"];
    NSMutableURLRequest *request = V12Request(origin, @"/dispatch", @"application/octet-stream", packet);
    [request setValue:[NSString stringWithFormat:@"Bearer %@", token] forHTTPHeaderField:@"Authorization"];
    [request setValue:[NSString stringWithFormat:@"%u", (unsigned)messageType] forHTTPHeaderField:@"DxxType"];

    V12ExecuteRequest(self.session, request, ^(NSData *data, NSURLResponse *response, NSError *error) {
        dispatch_async(dispatch_get_main_queue(), ^{
            NSError *requestError = error ?: V12HTTPError(response, NO);
            if ([requestError.domain isEqualToString:V12DirectErrorDomain] && requestError.code == 401) {
                [self handleUnauthorizedResponseForToken:token];
            }
            completion(requestError ? nil : data, requestError);
        });
    });
}

- (BOOL)signOutWithError:(NSError **)error {
    OSStatus status = SecItemDelete((__bridge CFDictionaryRef)V12KeychainQuery());
    if (status != errSecSuccess && status != errSecItemNotFound) {
        if (error) {
            *error = V12Error(V12DirectErrorKeychain, @"无法清除钥匙串中的 token，请解锁设备后重试。");
        }
        return NO;
    }
    self.loginGeneration++;
    self.loginInProgress = NO;
    @synchronized (self) {
        self.sessionRecord = nil;
        self.activeLoginHost = nil;
    }
    return YES;
}

- (void)refreshTargetDomainsIfNeeded {
    if (!self.isAuthenticated) {
        return;
    }
    NSURL *origin = [self activeServerOrigin];
    if (!origin) {
        return;
    }
    NSURLComponents *parts = [NSURLComponents componentsWithURL:origin resolvingAgainstBaseURL:NO];
    parts.path = @"/api/config";
    if (!parts.URL) {
        return;
    }
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:parts.URL
                                                           cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                       timeoutInterval:10];
    request.HTTPMethod = @"GET";
    [NSURLProtocol setProperty:@YES forKey:V12HandledPropertyKey inRequest:request];
    V12ExecuteRequest(self.session, request, ^(NSData *data, NSURLResponse *response, NSError *error) {
        if (error || ![response isKindOfClass:NSHTTPURLResponse.class]) {
            return;
        }
        NSHTTPURLResponse *http = (NSHTTPURLResponse *)response;
        if (http.statusCode != 200 || data.length == 0) {
            return;
        }
        id json = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
        NSDictionary *reply = [json isKindOfClass:NSDictionary.class] ? json : nil;
        NSArray<NSString *> *serverDomains = V12NormalizeDomains(reply[@"target_domains"]);
        if (serverDomains.count == 0) {
            return;
        }
        @synchronized (self) {
            self.cachedTargetDomains = serverDomains;
        }
        [NSUserDefaults.standardUserDefaults setObject:serverDomains forKey:V12DomainsPreference];
    });
}

@end

__attribute__((constructor))
static void V12DirectAutoInit(void) {
    @autoreleasepool {
        [V12DirectClient installNetworkInterceptor];
        V12DirectClient *client = [V12DirectClient sharedClient];
        [client refreshTargetDomainsIfNeeded];

        NSNotificationCenter *center = NSNotificationCenter.defaultCenter;
        [center addObserverForName:UIApplicationDidFinishLaunchingNotification
                            object:nil
                             queue:NSOperationQueue.mainQueue
                        usingBlock:^(NSNotification *note) {
            [client presentLoginIfNeededWithReason:nil force:NO];
        }];
        [center addObserverForName:UIApplicationDidBecomeActiveNotification
                            object:nil
                             queue:NSOperationQueue.mainQueue
                        usingBlock:^(NSNotification *note) {
            [client presentLoginIfNeededWithReason:nil force:NO];
        }];
    }
}
