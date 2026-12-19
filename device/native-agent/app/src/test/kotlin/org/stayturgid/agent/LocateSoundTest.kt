package org.stayturgid.agent

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/** Pure JVM tests for [LocateSoundSession] screen-on stopping and unconditional teardown. */
class LocateSoundTest {
    private class Recorder {
        val events = mutableListOf<String>()

        fun session(): LocateSoundSession =
            LocateSoundSession(
                cancelLease = { events.add("cancelLease") },
                stopPlayer = { events.add("stopPlayer") },
                cancelVibrator = { events.add("cancelVibrator") },
                restoreVolume = { events.add("restoreVolume") },
            )
    }

    @Test
    fun screenOnStopsActiveLocateSound() {
        val recorder = Recorder()
        val session = recorder.session()

        session.markPlaying()
        assertTrue(session.isPlaying())
        assertTrue(session.stopOnScreenOn())
        assertFalse(session.isPlaying())
        assertEquals(
            listOf("cancelLease", "stopPlayer", "cancelVibrator", "restoreVolume"),
            recorder.events,
        )
    }

    @Test
    fun screenOnIsNoOpWhenNothingIsPlaying() {
        val recorder = Recorder()
        val session = recorder.session()

        assertFalse(session.isPlaying())
        assertFalse(session.stopOnScreenOn())
        assertFalse(session.isPlaying())
        assertTrue(recorder.events.isEmpty())
    }

    @Test
    fun repeatedScreenOnAfterStopIsNoOp() {
        val recorder = Recorder()
        val session = recorder.session()

        session.markPlaying()
        assertTrue(session.stopOnScreenOn())
        val afterFirstStop = recorder.events.size

        assertFalse(session.stopOnScreenOn())
        assertEquals(afterFirstStop, recorder.events.size)
    }

    @Test
    fun screenOnStopsAgainAfterPlaybackRestarts() {
        val recorder = Recorder()
        val session = recorder.session()

        session.markPlaying()
        session.stop()
        recorder.events.clear()

        session.markPlaying()
        assertTrue(session.stopOnScreenOn())
        assertFalse(session.isPlaying())
        assertEquals(
            listOf("cancelLease", "stopPlayer", "cancelVibrator", "restoreVolume"),
            recorder.events,
        )
    }

    @Test
    fun explicitStopTearsDownEvenBeforeMarkPlaying() {
        val recorder = Recorder()
        val session = recorder.session()

        session.stop()
        assertFalse(session.isPlaying())
        assertEquals(
            listOf("cancelLease", "stopPlayer", "cancelVibrator", "restoreVolume"),
            recorder.events,
        )
    }
}
