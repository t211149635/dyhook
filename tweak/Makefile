TARGET := iphone:clang:latest:15.0
ARCHS = arm64

include $(THEOS)/makefiles/common.mk

# 用 library.mk 而不是 tweak.mk：不自动链接 libsubstrate。
# 本 tweak 用纯 objc runtime（method_setImplementation + C 函数 IMP），
# 注入砸壳 IPA 时不需要 substrate。
LIBRARY_NAME = MiniAppAdReward
MiniAppAdReward_FILES = MiniAppAdReward.x BanBypass.m
MiniAppAdReward_CFLAGS = -fobjc-arc -fobjc-exceptions -Wno-deprecated-declarations -Wno-unused-function
MiniAppAdReward_FRAMEWORKS = Foundation UIKit
MiniAppAdReward_LDFLAGS = -Wl,-undefined,dynamic_lookup -Wl,-not_for_dyld_shared_cache

include $(THEOS_MAKE_PATH)/library.mk
