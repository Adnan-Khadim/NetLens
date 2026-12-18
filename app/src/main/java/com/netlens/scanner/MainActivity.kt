package com.netlens.scanner

import android.Manifest
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.netlens.scanner.ui.navigation.NetLensRoot
import com.netlens.scanner.ui.settings.SettingsViewModel
import com.netlens.scanner.ui.theme.NetLensTheme
import dagger.hilt.android.AndroidEntryPoint

@AndroidEntryPoint
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            val settingsViewModel: SettingsViewModel = hiltViewModel()
            val settings by settingsViewModel.settings.collectAsStateWithLifecycle()

            val permLauncher = rememberLauncherForActivityResult(
                ActivityResultContracts.RequestMultiplePermissions()
            ) { }

            LaunchedEffect(Unit) {
                val perms = buildList {
                    add(Manifest.permission.ACCESS_FINE_LOCATION)
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        add(Manifest.permission.NEARBY_WIFI_DEVICES)
                        add(Manifest.permission.POST_NOTIFICATIONS)
                    }
                }
                permLauncher.launch(perms.toTypedArray())
            }

            NetLensTheme(themeMode = settings.themeMode) {
                if (!settings.acceptedResponsibleUse) {
                    AlertDialog(
                        onDismissRequest = {},
                        title = { Text("Authorized Network Use Only") },
                        text = {
                            Text("NetLens is built for administering, diagnosing, and auditing networks you own or have explicit permission to test. Do not scan unauthorized targets.")
                        },
                        confirmButton = {
                            TextButton(onClick = { settingsViewModel.acceptResponsibleUse() }) {
                                Text("I Understand")
                            }
                        }
                    )
                }
                NetLensRoot(settingsViewModel = settingsViewModel)
            }
        }
    }
}
