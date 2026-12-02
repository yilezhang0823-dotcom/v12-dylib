#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#include <stdint.h>

NS_ASSUME_NONNULL_BEGIN

FOUNDATION_EXPORT NSErrorDomain const V12DirectErrorDomain;

typedef NS_ERROR_ENUM(V12DirectErrorDomain, V12DirectErrorCode) {
    V12DirectErrorInvalidServer = 1000,
    V12DirectErrorInvalidInput,
    V12DirectErrorInvalidResponse,
    V12DirectErrorLoginInProgress,
    V12DirectErrorNotAuthenticated,
    V12DirectErrorKeychain,
};

typedef void (^V12DirectLoginCompletion)(NSError * _Nullable error);
typedef void (^V12DirectPacketCompletion)(NSData * _Nullable packet, NSError * _Nullable error);

/// V12Direct 客户端与免越狱动态库核心入口。
@interface V12DirectClient : NSObject

+ (instancetype)sharedClient;

- (instancetype)initWithDefaultServerAddress:(nullable NSString *)serverAddress NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;

@property (nonatomic, readonly, nullable, copy) NSString *serverAddress;
@property (nonatomic, readonly, getter=isAuthenticated) BOOL authenticated;
@property (nonatomic, readonly, copy) NSArray<NSString *> *targetDomains;

/// 安装网络层拦截（NSURLProtocol 与 NSURLSessionConfiguration hook）。幂等调用。
+ (void)installNetworkInterceptor;

/// 在当前活跃窗口顶层控制器自动弹出原生登录框（若已有弹窗或正在登录则忽略）。
- (void)presentLoginIfNeededWithReason:(nullable NSString *)reason force:(BOOL)force;

/// 从指定视图控制器弹出原生登录框。
- (void)presentLoginFromViewController:(UIViewController *)presenter
                            completion:(V12DirectLoginCompletion)completion;

- (void)loginWithServerAddress:(NSString *)serverAddress
                      username:(NSString *)username
                      password:(NSString *)password
                    completion:(V12DirectLoginCompletion)completion;

/// packet 为完整的二进制游戏包（包含 6 字节 v12 包头）。
- (void)sendPacket:(NSData *)packet
       messageType:(uint16_t)messageType
        completion:(V12DirectPacketCompletion)completion;

/// 清除本机已保存的登录态（保留上次输入的服务器地址）。
- (BOOL)signOutWithError:(NSError * _Nullable * _Nullable)error;

@end

NS_ASSUME_NONNULL_END
