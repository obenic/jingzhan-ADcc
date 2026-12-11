package com.adcc.relaypreview;

import android.app.job.JobParameters;
import android.app.job.JobService;
import android.os.PersistableBundle;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

public class BgTaskJobService extends JobService {

    private ExecutorService bgPool;
    private final ConcurrentHashMap<Integer, Future<?>> runningTasks = new ConcurrentHashMap<Integer, Future<?>>();

    @Override
    public void onCreate() {
        super.onCreate();
        bgPool = Executors.newSingleThreadExecutor();
    }

    @Override
    public boolean onStartJob(final JobParameters params) {
        if (params == null) return false;
        final int jobId = params.getJobId();
        PersistableBundle pb = params.getExtras();
        final boolean doCheckin = pb != null && pb.getInt("doCheckin", 0) == 1;
        final boolean doRefresh = pb == null || pb.getInt("doRefresh", 1) == 1;
        final boolean notify = pb != null && pb.getInt("notify", 1) == 1;

        if (bgPool == null || bgPool.isShutdown()) {
            bgPool = Executors.newSingleThreadExecutor();
        }
        Future<?> prev = runningTasks.remove(jobId);
        if (prev != null) {
            try { prev.cancel(true); } catch (Exception ignored) {}
        }
        final Future<?>[] self = new Future<?>[1];
        Future<?> f = bgPool.submit(new Runnable() {
            @Override
            public void run() {
                try {
                    MirrorNativeKit.runBackgroundSyncAndCheckin(
                            BgTaskJobService.this, doCheckin, doRefresh, notify);
                } catch (Throwable ex) {
                    MirrorNativeKit.appendDiagLogEx(BgTaskJobService.this, "ERR", "bg-job", "onStartJob:" + jobId, 0,
                            MirrorNativeKit.formatThrowableBrief(ex), false);
                } finally {
                    if (self[0] != null) runningTasks.remove(jobId, self[0]);
                    MirrorNativeKit.requestWidgetRefreshUI(BgTaskJobService.this);
                    jobFinished(params, false);
                }
            }
        });
        self[0] = f;
        runningTasks.put(jobId, f);
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        if (params != null) {
            Future<?> f = runningTasks.remove(params.getJobId());
            if (f != null) {
                try { f.cancel(true); } catch (Exception ignored) {}
            }
        }
        return false;
    }

    @Override
    public void onDestroy() {
        for (Future<?> f : runningTasks.values()) {
            if (f != null) {
                try { f.cancel(true); } catch (Exception ignored) {}
            }
        }
        runningTasks.clear();
        if (bgPool != null) {
            try { bgPool.shutdownNow(); } catch (Exception ignored) {}
            bgPool = null;
        }
        super.onDestroy();
    }
}
