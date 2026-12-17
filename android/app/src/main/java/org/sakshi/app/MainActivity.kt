package org.sakshi.app

import android.Manifest
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.annotation.DrawableRes
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import org.sakshi.app.ui.EncounterDetailScreen
import org.sakshi.app.ui.EncountersScreen
import org.sakshi.app.ui.IdentityScreen
import org.sakshi.app.ui.MeetScreen
import org.sakshi.app.ui.OnboardingScreen
import org.sakshi.app.ui.SakshiTheme
import org.sakshi.app.ui.VerifyScreen

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val app = application as SakshiApp
        setContent {
            SakshiTheme { Root(app) }
        }
    }

    companion object {
        val PERMISSIONS: Array<String> = buildList {
            add(Manifest.permission.BLUETOOTH_SCAN)
            add(Manifest.permission.BLUETOOTH_ADVERTISE)
            add(Manifest.permission.BLUETOOTH_CONNECT)
            add(Manifest.permission.POST_NOTIFICATIONS)
            if (Build.VERSION.SDK_INT >= 36) add("android.permission.RANGING")
        }.toTypedArray()
    }
}

private enum class Tab(val label: String, @DrawableRes val icon: Int) {
    Identity("Identity", R.drawable.ic_person),
    Meet("Meet", R.drawable.ic_bluetooth),
    Encounters("Encounters", R.drawable.ic_history),
    Verify("Verify", R.drawable.ic_verified),
}

@Composable
private fun Root(app: SakshiApp) {
    val device by app.repo.device.collectAsState()
    if (device == null) {
        OnboardingScreen(app)
        return
    }
    var tab by rememberSaveable { mutableStateOf(Tab.Meet) }
    var openRecord by remember { mutableStateOf<Long?>(null) }
    Scaffold(
        bottomBar = {
            NavigationBar(containerColor = MaterialTheme.colorScheme.surfaceContainer) {
                Tab.entries.forEach { t ->
                    NavigationBarItem(
                        selected = tab == t,
                        onClick = { tab = t; openRecord = null },
                        icon = { Icon(painterResource(t.icon), null) },
                        label = { Text(t.label) },
                    )
                }
            }
        },
    ) { pad ->
        val m = Modifier.padding(pad)
        when (tab) {
            Tab.Identity -> IdentityScreen(app, m)
            Tab.Meet -> MeetScreen(app, m)
            Tab.Encounters -> openRecord?.let { EncounterDetailScreen(app, it, m) { openRecord = null } }
                ?: EncountersScreen(app, m) { openRecord = it }
            Tab.Verify -> VerifyScreen(app, m)
        }
    }
}
