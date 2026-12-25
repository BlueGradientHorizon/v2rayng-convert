package com.bghorizon.v2rayngconvert

import android.app.Activity
import android.app.Application
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.res.Configuration
import android.content.res.Resources
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.widget.Toast
import java.lang.ref.WeakReference
import java.lang.reflect.Field
import java.lang.reflect.Method
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/**
 * Reflection bridge to the target v2rayNG classes.
 *
 * The module classes may live in a different class loader than the target app, so all
 * access to v2rayNG types goes through the class loader supplied by LSPosed.
 */
internal object TargetBridge {
    private const val TAG = "V2rayNgConvert"

    data class SubscriptionRecord(
        val guid: String,
        val remarks: String,
    )

    private val lock = Any()
    private val classCache = ConcurrentHashMap<String, Class<*>>()
    private val methodCache = ConcurrentHashMap<String, Method>()
    private val fieldCache = ConcurrentHashMap<String, Field>()

    @Volatile
    private var targetClassLoader: ClassLoader? = null

    @Volatile
    private var activityRef: WeakReference<Activity>? = null

    @Volatile
    private var viewModelRef: WeakReference<Any>? = null

    @Volatile
    private var appContextRef: WeakReference<Context>? = null

    @Volatile
    private var moduleApplicationInfo: ApplicationInfo? = null

    fun setModuleApplicationInfo(info: ApplicationInfo) {
        moduleApplicationInfo = info
    }

    fun setClassLoader(loader: ClassLoader) {
        if (targetClassLoader !== loader) {
            synchronized(lock) {
                targetClassLoader = loader
                classCache.clear()
                methodCache.clear()
                fieldCache.clear()
            }
        }
    }

    fun setActivity(activity: Activity) {
        activityRef = WeakReference(activity)
        appContextRef = WeakReference(activity.applicationContext)
    }

    fun setViewModel(viewModel: Any) {
        viewModelRef = WeakReference(viewModel)
        if (appContextRef?.get() == null) {
            runCatching {
                val app = viewModel.javaClass.getMethod("getApplication").invoke(viewModel) as? Application
                if (app != null) appContextRef = WeakReference(app)
            }
        }
    }

    fun currentActivity(): Activity? = activityRef?.get()

    fun currentViewModel(): Any? = viewModelRef?.get()

    fun applicationContext(): Context? = appContextRef?.get() ?: currentActivity()?.applicationContext

    fun loadClass(name: String): Class<*> {
        val loader = targetClassLoader
            ?: throw IllegalStateException("Target class loader is not ready")
        return classCache.getOrPut(name) { Class.forName(name, false, loader) }
    }

    fun currentClassLoader(): ClassLoader? = targetClassLoader

    private fun method(className: String, name: String, vararg parameterTypes: Class<*>): Method {
        val key = className + "#" + name + parameterTypes.joinToString(",") { it.name }
        return methodCache.getOrPut(key) {
            loadClass(className).getMethod(name, *parameterTypes).apply {
                isAccessible = true
            }
        }
    }

    private fun methodByCount(className: String, name: String, parameterCount: Int): Method {
        val key = className + "#" + name + "#" + parameterCount
        return methodCache.getOrPut(key) {
            loadClass(className).declaredMethods.firstOrNull {
                it.name == name && it.parameterCount == parameterCount
            }?.apply { isAccessible = true }
                ?: throw NoSuchMethodException("$className.$name/$parameterCount")
        }
    }

    private fun field(className: String, name: String): Field {
        val key = className + "#" + name
        return fieldCache.getOrPut(key) {
            loadClass(className).getDeclaredField(name).apply { isAccessible = true }
        }
    }

    private fun mmkvInstance(): Any {
        return loadClass("com.v2ray.ang.handler.MmkvManager").getField("INSTANCE").get(null)
    }

    fun getFieldValue(target: Any, name: String): Any? {
        return field(target.javaClass.name, name).get(target)
    }

    fun setFieldValue(target: Any, name: String, value: Any?) {
        field(target.javaClass.name, name).set(target, value)
    }

    fun createProfile(configTypeName: String): Any {
        val enumType = loadClass("com.v2ray.ang.enums.EConfigType")
            .getField(configTypeName).get(null)
        val profileClass = loadClass("com.v2ray.ang.dto.entities.ProfileItem")
        val companion = profileClass.getField("Companion").get(null)
        val create = companion.javaClass.methods.firstOrNull {
            it.name == "create" && it.parameterCount == 1 &&
                it.parameterTypes[0].name == "com.v2ray.ang.enums.EConfigType"
        } ?: throw NoSuchMethodException("ProfileItem.Companion.create")
        return create.invoke(companion, enumType)
            ?: throw IllegalStateException("ProfileItem.create returned null")
    }

    fun configTypeName(profile: Any): String {
        val type = getFieldValue(profile, "configType")
        return (type as? Enum<*>)?.name.orEmpty()
    }

    fun profileRemarks(profile: Any): String {
        return (getFieldValue(profile, "remarks") as? String).orEmpty()
    }

    @Suppress("UNCHECKED_CAST")
    fun decodeServerList(subscriptionId: String): List<String> {
        val result = method(
            "com.v2ray.ang.handler.MmkvManager",
            "decodeServerList",
            String::class.java
        ).invoke(mmkvInstance(), subscriptionId)
        return result as? List<String> ?: emptyList()
    }

    fun decodeServerConfig(guid: String): Any? {
        return method(
            "com.v2ray.ang.handler.MmkvManager",
            "decodeServerConfig",
            String::class.java
        ).invoke(mmkvInstance(), guid)
    }

    fun decodeServerRaw(guid: String): String? {
        return method(
            "com.v2ray.ang.handler.MmkvManager",
            "decodeServerRaw",
            String::class.java
        ).invoke(mmkvInstance(), guid) as? String
    }

    @Suppress("UNCHECKED_CAST")
    fun decodeSubscriptions(): List<SubscriptionRecord> {
        val rows = method(
            "com.v2ray.ang.handler.MmkvManager",
            "decodeSubscriptions"
        ).invoke(mmkvInstance()) as? List<Any> ?: return emptyList()
        return rows.mapNotNull { row ->
            val guid = getFieldValue(row, "guid") as? String ?: return@mapNotNull null
            val item = getFieldValue(row, "subscription") ?: return@mapNotNull null
            val remarks = (getFieldValue(item, "remarks") as? String).orEmpty()
            SubscriptionRecord(guid, remarks)
        }
    }

    fun decodeSubscription(subscriptionId: String): Any? {
        return method(
            "com.v2ray.ang.handler.MmkvManager",
            "decodeSubscription",
            String::class.java
        ).invoke(mmkvInstance(), subscriptionId)
    }

    fun newSubscriptionItem(remarks: String): Any {
        val itemClass = loadClass("com.v2ray.ang.dto.entities.SubscriptionItem")
        val item = itemClass.getDeclaredConstructor().newInstance()
        setFieldValue(item, "remarks", remarks)
        setFieldValue(item, "url", "")
        return item
    }

    fun encodeSubscription(guid: String, item: Any) {
        val itemClass = loadClass("com.v2ray.ang.dto.entities.SubscriptionItem")
        method(
            "com.v2ray.ang.handler.MmkvManager",
            "encodeSubscription",
            String::class.java,
            itemClass
        ).invoke(mmkvInstance(), guid, item)
    }

    fun saveServerProfiles(profiles: Map<String, Any>, subscriptionId: String) {
        val managerClass = loadClass("com.v2ray.ang.handler.MmkvManager")
        val saveMethod = managerClass.declaredMethods.firstOrNull {
            it.name.startsWith("saveServerProfiles") &&
                it.parameterCount == 4 &&
                it.parameterTypes[0] == Map::class.java &&
                it.parameterTypes[1] == Map::class.java &&
                it.parameterTypes[2] == String::class.java &&
                it.parameterTypes[3] == Boolean::class.javaPrimitiveType
        }?.apply { isAccessible = true }
            ?: throw NoSuchMethodException("MmkvManager.saveServerProfiles")
        saveMethod.invoke(mmkvInstance(), profiles, emptyMap<String, String>(), subscriptionId, false)
    }

    fun removeServers(guids: List<String>, subscriptionId: String) {
        method(
            "com.v2ray.ang.handler.MmkvManager",
            "removeServers",
            List::class.java,
            String::class.java
        ).invoke(mmkvInstance(), guids, subscriptionId)
    }

    fun selectedGroupId(viewModel: Any): String {
        val uiStateFlow = methodByCount(
            viewModel.javaClass.name,
            "getUiState",
            0
        ).invoke(viewModel) ?: return ""
        val uiState = uiStateFlow.javaClass.methods.firstOrNull {
            it.name == "getValue" && it.parameterCount == 0
        }?.apply { isAccessible = true }?.invoke(uiStateFlow) ?: return ""
        val id = uiState.javaClass.methods.firstOrNull {
            it.name == "getSelectedGroupId" && it.parameterCount == 0
        }?.invoke(uiState) as? String
        return id.orEmpty()
    }

    fun refreshGroups(viewModel: Any) {
        val actionClass = loadClass("com.v2ray.ang.ui.mobile.main.MainAction\$RefreshGroups")
        val action = actionClass.getField("INSTANCE").get(null)
        val actionBase = loadClass("com.v2ray.ang.ui.mobile.main.MainAction")
        method(
            viewModel.javaClass.name,
            "onAction",
            actionBase
        ).invoke(viewModel, action)
    }

    fun dismissMenu() {
        val activity = currentActivity() ?: return
        runCatching {
            val dispatcherMethod = activity.javaClass.methods.firstOrNull {
                it.name == "getOnBackPressedDispatcher" && it.parameterCount == 0
            }
            val dispatcher = dispatcherMethod?.invoke(activity)
            if (dispatcher != null) {
                dispatcher.javaClass.methods.firstOrNull {
                    it.name == "onBackPressed" && it.parameterCount == 0
                }?.invoke(dispatcher)
            } else {
                activity.onBackPressed()
            }
        }.onFailure {
            runCatching { activity.onBackPressed() }
        }
    }

    fun toast(message: String) {
        val text = message.take(500)
        val post = {
            val context = applicationContext()
            if (context != null) {
                runCatching { Toast.makeText(context, text, Toast.LENGTH_LONG).show() }
            }
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            post()
        } else {
            Handler(Looper.getMainLooper()).post(post)
        }
    }

    fun getString(resId: Int, vararg formatArgs: Any?): String {
        val context = applicationContext() ?: error("Application context is not ready")
        val localized = localizedContext(context)
        val appInfo = moduleApplicationInfo ?: error("Module application info is not ready")
        val configuration = Configuration(localized.resources.configuration)
        val resources = try {
            val baseResources = localized.packageManager.getResourcesForApplication(appInfo)
            Resources(baseResources.assets, localized.resources.displayMetrics, configuration)
        } catch (_: Exception) {
            val moduleContext = context.createPackageContext(
                appInfo.packageName,
                Context.CONTEXT_IGNORE_SECURITY
            )
            moduleContext.createConfigurationContext(configuration).resources
        }
        return if (formatArgs.isEmpty()) {
            resources.getString(resId)
        } else {
            resources.getString(resId, *formatArgs)
        }
    }

    private fun localizedContext(context: Context): Context {
        return try {
            val manager = loadClass("com.v2ray.ang.handler.AppLocaleManager")
                .getField("INSTANCE").get(null)
            val method = manager.javaClass.getMethod("localizedContext", Context::class.java)
            method.invoke(manager, context) as? Context ?: context
        } catch (_: Exception) {
            context
        }
    }

    fun newGuid(): String = UUID.randomUUID().toString().replace("-", "")

    fun logInfo(message: String) {
        runCatching { Log.i(TAG, message) }
    }

    fun logWarning(message: String, throwable: Throwable? = null) {
        runCatching {
            if (throwable == null) Log.w(TAG, message) else Log.w(TAG, message, throwable)
        }
    }
}
