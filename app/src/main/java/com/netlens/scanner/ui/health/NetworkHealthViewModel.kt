package com.netlens.scanner.ui.health

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.netlens.scanner.core.database.HealthCheckEntity
import com.netlens.scanner.core.intelligence.NetworkHealthEngine
import com.netlens.scanner.core.model.NetworkHealthSnapshot
import com.netlens.scanner.data.NetLensRepository
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import javax.inject.Inject

@HiltViewModel
class NetworkHealthViewModel @Inject constructor(
    private val healthEngine: NetworkHealthEngine,
    private val repository: NetLensRepository
) : ViewModel() {

    private val _snapshot = MutableStateFlow<NetworkHealthSnapshot?>(null)
    val snapshot: StateFlow<NetworkHealthSnapshot?> = _snapshot.asStateFlow()

    private val _isChecking = MutableStateFlow(false)
    val isChecking: StateFlow<Boolean> = _isChecking.asStateFlow()

    val history: StateFlow<List<HealthCheckEntity>> =
        repository.observeHealthHistory().stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    init {
        runCheck()
    }

    fun runCheck() {
        if (_isChecking.value) return
        viewModelScope.launch {
            _isChecking.value = true
            try {
                val result = healthEngine.runHealthCheck()
                _snapshot.value = result
                repository.saveHealthCheck(repository.getCurrentNetwork(), result)
            } finally {
                _isChecking.value = false
            }
        }
    }
}
