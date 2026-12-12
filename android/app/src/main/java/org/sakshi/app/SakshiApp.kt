package org.sakshi.app

import android.app.Application
import org.sakshi.app.anchors.Publisher
import org.sakshi.app.ble.MeetController
import org.sakshi.app.data.Repo
import org.sakshi.app.eval.EvalLog
import org.sakshi.app.ranging.RangingSupport

class SakshiApp : Application() {
    lateinit var repo: Repo
    lateinit var log: EvalLog
    lateinit var publisher: Publisher
    lateinit var meet: MeetController
    lateinit var ranging: RangingSupport

    override fun onCreate() {
        super.onCreate()
        repo = Repo(this)
        log = EvalLog(this)
        publisher = Publisher(repo, log)
        meet = MeetController(this, repo, log, publisher)
        ranging = RangingSupport(this)
    }
}
