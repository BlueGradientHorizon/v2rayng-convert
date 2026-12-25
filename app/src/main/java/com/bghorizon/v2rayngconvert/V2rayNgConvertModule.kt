package com.bghorizon.v2rayngconvert

import android.app.Activity
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.Log
import io.github.libxposed.api.XposedInterface
import io.github.libxposed.api.XposedModule
import io.github.libxposed.api.XposedModuleInterface
import java.lang.reflect.Constructor
import java.lang.reflect.InvocationHandler
import java.lang.reflect.Method
import java.lang.reflect.Proxy

class V2rayNgConvertModule : XposedModule() {

    private data class HookSpec(
        val id: String,
        val label: String,
        val method: Method,
        val hooker: XposedInterface.Hooker,
    )

    private val hookLock = Any()
    private val installedHandles = mutableListOf<XposedInterface.HookHandle>()
    private var hooksInstalled = false

    @Volatile
    private var fakeMenuAction: Any? = null

    @Volatile
    private var functionInvokeMethod: Method? = null

    @Volatile
    private var function1Class: Class<*>? = null

    override fun onModuleLoaded(param: XposedModuleInterface.ModuleLoadedParam) {
        Log.i(TAG, "Module loaded in process=${param.processName}")
    }

    override fun onPackageReady(param: XposedModuleInterface.PackageReadyParam) {
        if (param.packageName != TARGET_PACKAGE_PLAYSTORE && param.packageName != TARGET_PACKAGE_FDROID) {
            return
        }
        Log.i(TAG, "Package ready: package=${param.packageName}, first=${param.isFirstPackage}")
        TargetBridge.setClassLoader(param.classLoader)
        setModuleApplicationInfo()
        synchronized(hookLock) {
            if (hooksInstalled) return
            hooksInstalled = true
        }
        installHooks()
    }

    override fun onHotReloading(param: XposedModuleInterface.HotReloadingParam): Boolean {
        if (!ConversionRuntime.prepareForHotReload()) {
            Log.w(TAG, "Hot reload rejected: conversion is still running")
            return false
        }
        param.setSavedInstanceState(
            arrayOf<Any?>(
                TargetBridge.currentActivity(),
                TargetBridge.currentViewModel(),
                TargetBridge.currentClassLoader(),
            )
        )
        synchronized(hookLock) {
            synchronized(installedHandles) {
                installedHandles.clear()
            }
            fakeMenuAction = null
            functionInvokeMethod = null
            function1Class = null
            hooksInstalled = false
        }
        Log.i(TAG, "Module is ready for hot reload")
        return true
    }

    override fun onHotReloaded(param: XposedModuleInterface.HotReloadedParam) {
        Log.i(TAG, "Module hot reloaded")
        setModuleApplicationInfo()

        val saved = param.savedInstanceState as? Array<*>
        val activity = saved?.getOrNull(0) as? Activity
        val viewModel = saved?.getOrNull(1)
        val savedLoader = saved?.getOrNull(2) as? ClassLoader
        val classLoader = savedLoader
            ?: activity?.javaClass?.classLoader
            ?: viewModel?.javaClass?.classLoader
        if (classLoader != null) TargetBridge.setClassLoader(classLoader)
        if (activity != null) TargetBridge.setActivity(activity)
        if (viewModel != null) TargetBridge.setViewModel(viewModel)

        val specs = buildHookSpecs()
        val newHandles = mutableListOf<XposedInterface.HookHandle>()
        val matchedIds = mutableSetOf<String>()

        for (oldHandle in param.oldHookHandles) {
            val spec = specs.firstOrNull { it.id == oldHandle.id }
                ?: specs.firstOrNull { it.method == oldHandle.executable }
            if (spec == null || spec.id in matchedIds) {
                runCatching { oldHandle.unhook() }
                    .onFailure { Log.w(TAG, "Failed to unhook obsolete hook", it) }
                continue
            }
            runCatching {
                val replaced = oldHandle.replaceHook(spec.hooker)
                if (replaced != null) {
                    newHandles += replaced
                    matchedIds += spec.id
                }
            }.onFailure {
                Log.w(TAG, "Failed to replace hook ${spec.label}", it)
                runCatching { oldHandle.unhook() }
            }
        }

        for (spec in specs) {
            if (spec.id in matchedIds) continue
            runCatching {
                val handle = hook(spec.method).setId(spec.id).intercept(spec.hooker)
                newHandles += handle
                matchedIds += spec.id
            }.onFailure {
                Log.w(TAG, "Failed to install hook ${spec.label} after hot reload", it)
            }
        }

        synchronized(hookLock) {
            synchronized(installedHandles) {
                installedHandles.clear()
                installedHandles.addAll(newHandles)
            }
            hooksInstalled = true
        }
    }

    private fun setModuleApplicationInfo() {
        runCatching { TargetBridge.setModuleApplicationInfo(moduleApplicationInfo) }
            .onFailure { Log.w(TAG, "Failed to read module application info", it) }
    }

    private fun installHooks() {
        val specs = buildHookSpecs()
        for (spec in specs) {
            runCatching {
                val handle = hook(spec.method).setId(spec.id).intercept(spec.hooker)
                synchronized(installedHandles) {
                    installedHandles += handle
                }
            }.onFailure {
                Log.w(TAG, "Failed to install hook ${spec.label}", it)
            }
        }
    }

    private fun buildHookSpecs(): List<HookSpec> {
        val specs = mutableListOf<HookSpec>()
        fun add(block: () -> HookSpec) {
            runCatching(block)
                .onSuccess { specs += it }
                .onFailure { Log.w(TAG, "Failed to prepare hook", it) }
        }
        add { buildMainViewModelHook() }
        add { buildMainActivityHook() }
        add { buildMoreMenuHook() }
        add { buildStringResourceHook() }
        return specs
    }

    private fun buildMainViewModelHook(): HookSpec {
        val viewModelClass = TargetBridge.loadClass("com.v2ray.ang.vm.MainViewModel")
        val actionClass = TargetBridge.loadClass("com.v2ray.ang.ui.mobile.main.MainAction")
        val onAction = viewModelClass.declaredMethods.firstOrNull {
            it.name == "onAction" && it.parameterCount == 1 &&
                it.parameterTypes[0] == actionClass
        } ?: error("MainViewModel.onAction not found")

        return HookSpec(
            HOOK_ID_MAIN_VIEW_MODEL,
            "MainViewModel",
            onAction,
            XposedInterface.Hooker { chain ->
                val receiver = chain.thisObject
                if (receiver != null) TargetBridge.setViewModel(receiver)
                chain.proceed()
            },
        )
    }

    private fun buildMainActivityHook(): HookSpec {
        val activityClass = TargetBridge.loadClass("com.v2ray.ang.ui.mobile.main.MainActivity")
        val onCreate = activityClass.getDeclaredMethod("onCreate", Bundle::class.java)

        return HookSpec(
            HOOK_ID_MAIN_ACTIVITY,
            "MainActivity",
            onCreate,
            XposedInterface.Hooker { chain ->
                val result = chain.proceed()
                val activity = chain.thisObject as? Activity
                if (activity != null) TargetBridge.setActivity(activity)
                result
            },
        )
    }

    private fun buildMoreMenuHook(): HookSpec {
        val menuKt = TargetBridge.loadClass("com.v2ray.ang.ui.mobile.compose.MenuKt")
        val dropdownItems = menuKt.declaredMethods.firstOrNull {
            it.name == "AppDropdownMenuItems" &&
                it.parameterCount == 5 &&
                it.parameterTypes[0] == List::class.java
        } ?: error("AppDropdownMenuItems not found")

        return HookSpec(
            HOOK_ID_MORE_MENU,
            "more menu",
            dropdownItems,
            XposedInterface.Hooker { chain ->
                val args = chain.args
                val items = args[0] as? List<*>
                val activity = TargetBridge.currentActivity()
                val isMoreMenu = items != null && items.isNotEmpty() &&
                    items.firstOrNull()?.javaClass?.name == MAIN_MORE_MENU_ACTION
                val activityAlive = activity != null &&
                    activity.javaClass.name == MAIN_ACTIVITY &&
                    !activity.isFinishing && !activity.isDestroyed

                if (isMoreMenu && activityAlive) {
                    val originalItems = items!!
                    val fakeAction = fakeMenuAction ?: createFakeMenuAction().also { fakeMenuAction = it }
                    val wrappedItems = ArrayList<Any?>(originalItems.size + 1).apply {
                        addAll(originalItems)
                        add(fakeAction)
                    }
                    val selectedProxy = buildFunctionProxy(args[2] as Any) { item ->
                        if (item === fakeAction) {
                            // The target callback clears the dropdown's "expanded" state before
                            // dispatching the enum value. The synthetic value has an invalid
                            // ordinal, so the dispatch throws after the menu was closed; swallow it.
                            runCatching { invokeTargetFunction(args[2] as Any, item) }
                            onConvertMenuClicked()
                            null
                        } else {
                            invokeTargetFunction(args[2] as Any, item)
                        }
                    }
                    val incoming = args[4] as? Int ?: 0
                    // Force Compose to treat the changed list/callback as changed so a remembered
                    // lambda cannot bypass the wrapper. Bits: 0x4/0x20/0x100 = changed,
                    // 0x2/0x10/0x80 = unchanged.
                    val changed = (incoming and 0x1B6.inv()) or 0x124
                    val newArgs = arrayOf<Any>(
                        wrappedItems,
                        args[1] as Any,
                        selectedProxy,
                        args[3] as Any,
                        changed,
                    )
                    chain.proceed(newArgs)
                } else {
                    chain.proceed()
                }
            },
        )
    }

    private fun buildStringResourceHook(): HookSpec {
        val stringResources = TargetBridge.loadClass("androidx.compose.ui.res.StringResources_androidKt")
        val stringResource = stringResources.declaredMethods.firstOrNull {
            it.name == "stringResource" && it.parameterCount == 3 &&
                it.parameterTypes[0] == Int::class.javaPrimitiveType
        } ?: error("stringResource not found")

        return HookSpec(
            HOOK_ID_STRING_RESOURCE,
            "stringResource",
            stringResource,
            XposedInterface.Hooker { chain ->
                val id = chain.getArg(0) as? Int
                if (id == SENTINEL_RESOURCE_ID) {
                    TargetBridge.getString(R.string.menu_convert_xray_profiles)
                } else {
                    chain.proceed()
                }
            },
        )
    }

    private fun createFakeMenuAction(): Any {
        val actionClass = TargetBridge.loadClass(MAIN_MORE_MENU_ACTION)
        val ctor: Constructor<*> = actionClass.declaredConstructors.firstOrNull {
            it.parameterCount == 3 &&
                it.parameterTypes[0] == String::class.java &&
                it.parameterTypes[1] == Int::class.javaPrimitiveType &&
                it.parameterTypes[2] == Int::class.javaPrimitiveType
        } ?: error("MainMoreMenuAction constructor not found")
        ctor.isAccessible = true
        // Invalid ordinal: dispatching this synthetic value after closing the menu always
        // fails in the target's enum switch before any action could run.
        return ctor.newInstance("CONVERT_CUSTOM_XRAY", -1, SENTINEL_RESOURCE_ID)
    }

    private fun ensureFunction1() {
        if (functionInvokeMethod == null) {
            val fnClass = TargetBridge.loadClass("kotlin.jvm.functions.Function1")
            function1Class = fnClass
            functionInvokeMethod = fnClass.getMethod("invoke", Any::class.java)
        }
    }

    private fun invokeTargetFunction(target: Any, arg: Any?): Any? {
        ensureFunction1()
        val method = functionInvokeMethod ?: error("Function1.invoke not resolved")
        return method.invoke(target, arg)
    }

    private fun buildFunctionProxy(
        original: Any,
        dispatch: (Any?) -> Any?,
    ): Any {
        val resolvedClass = function1Class ?: run {
            ensureFunction1()
            function1Class
        } ?: error("Function1 class not resolved")
        val handler = InvocationHandler { proxy, method, args ->
            when (method.name) {
                "invoke" -> dispatch(args?.getOrNull(0))
                "toString" -> "V2rayNgConvertMenuFunctionProxy"
                "hashCode" -> System.identityHashCode(proxy)
                "equals" -> proxy === args?.getOrNull(0)
                else -> null
            }
        }
        val loader = resolvedClass.classLoader ?: original.javaClass.classLoader
        return Proxy.newProxyInstance(loader, arrayOf(resolvedClass), handler)
    }

    private fun onConvertMenuClicked() {
        val viewModel = TargetBridge.currentViewModel()
        if (viewModel == null) {
            TargetBridge.toast(TargetBridge.getString(R.string.toast_v2rayng_not_ready))
            return
        }
        ConversionRuntime.start(viewModel)
    }

    companion object {
        private const val TAG = "V2rayNgConvert"
        private const val TARGET_PACKAGE_PLAYSTORE = "com.v2ray.ang"
        private const val TARGET_PACKAGE_FDROID = "com.v2ray.ang.fdroid"
        private const val MAIN_MORE_MENU_ACTION =
            "com.v2ray.ang.ui.mobile.main.component.MainMoreMenuAction"
        private const val MAIN_ACTIVITY =
            "com.v2ray.ang.ui.mobile.main.MainActivity"
        private const val SENTINEL_RESOURCE_ID = 0x4F584D4C
        private const val HOOK_ID_MAIN_VIEW_MODEL = "v2rayng-convert.main-viewmodel"
        private const val HOOK_ID_MAIN_ACTIVITY = "v2rayng-convert.main-activity"
        private const val HOOK_ID_MORE_MENU = "v2rayng-convert.more-menu"
        private const val HOOK_ID_STRING_RESOURCE = "v2rayng-convert.string-resource"
    }
}

internal object ConversionRuntime {
    private const val TAG = "V2rayNgConvert"
    private val lock = Any()
    private val mainHandler by lazy { Handler(Looper.getMainLooper()) }
    private var activeThread: Thread? = null
    private var pendingUi: Runnable? = null
    private var reloading = false

    fun start(viewModel: Any) {
        synchronized(lock) {
            if (reloading || activeThread?.isAlive == true || pendingUi != null) return
            val thread = Thread {
                try {
                    val outcome = CustomXrayConversion.convertSelected(viewModel)
                    val runnable = object : Runnable {
                        override fun run() {
                            try {
                                if (outcome.changed) {
                                    runCatching { TargetBridge.refreshGroups(viewModel) }
                                        .onFailure { Log.w(TAG, "Failed to refresh groups", it) }
                                }
                                TargetBridge.toast(CustomXrayConversion.buildOutcomeMessage(outcome))
                            } finally {
                                synchronized(lock) {
                                    if (pendingUi === this) pendingUi = null
                                }
                            }
                        }
                    }
                    synchronized(lock) {
                        pendingUi = runnable
                    }
                    mainHandler.post(runnable)
                } finally {
                    synchronized(lock) {
                        if (activeThread === Thread.currentThread()) activeThread = null
                    }
                }
            }.apply {
                name = "v2rayng-xray-convert"
                isDaemon = true
            }
            activeThread = thread
            thread.start()
        }
    }

    fun prepareForHotReload(): Boolean {
        synchronized(lock) {
            if (activeThread?.isAlive == true) return false
            pendingUi?.let { mainHandler.removeCallbacks(it) }
            pendingUi = null
            activeThread = null
            reloading = true
            return true
        }
    }
}
