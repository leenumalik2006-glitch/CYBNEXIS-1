package com.cybnexis.ui.fx;

import javafx.application.Platform;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.net.URL;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FxmlResourceTest {

    @BeforeAll
    static void startJavaFx() throws InterruptedException {
        CountDownLatch started = new CountDownLatch(1);
        Platform.startup(started::countDown);
        if (!started.await(10, TimeUnit.SECONDS)) {
            throw new IllegalStateException("JavaFX toolkit did not start.");
        }
    }

    @AfterAll
    static void stopJavaFx() {
        Platform.exit();
    }

    @Test
    void mainAndWorkspaceViewsLoadWithTheirControllers() throws Exception {
        FutureTask<Void> loadViews = new FutureTask<>(() -> {
            URL mainView = FxmlResourceTest.class.getResource(
                    "/com/cybnexis/ui/fx/MainView.fxml");
            URL workspaceView = FxmlResourceTest.class.getResource(
                    "/com/cybnexis/ui/fx/WorkspacePage.fxml");
            URL stylesheet = FxmlResourceTest.class.getResource(
                    "/com/cybnexis/ui/fx/cybnexis.css");
            URL configuration = FxmlResourceTest.class.getResource(
                    "/config.properties");
            assertNotNull(mainView);
            assertNotNull(workspaceView);
            assertNotNull(stylesheet);
            assertNotNull(configuration);
            Parent main = new FXMLLoader(mainView).load();
            FXMLLoader workspaceLoader = new FXMLLoader(workspaceView);
            Parent workspace = workspaceLoader.load();
            assertNotNull(main);
            assertNotNull(workspace);
            List<String> navigationLabels = main.lookupAll(".nav-button").stream()
                    .filter(Button.class::isInstance)
                    .map(Button.class::cast)
                    .map(Button::getText)
                    .toList();
            assertEquals(11, navigationLabels.size());
            assertTrue(main.lookupAll(".nav-button").stream()
                    .filter(Button.class::isInstance)
                    .map(Button.class::cast)
                    .allMatch(button -> Double.isInfinite(button.getMaxWidth())));
            assertTrue(navigationLabels.containsAll(List.of(
                    "Threat intelligence", "Blocklist", "Administration")));
            assertNotNull(workspace.lookup("#actionSeven"));
            assertNotNull(workspace.lookup("#reportFilters"));
            assertNotNull(workspace.lookup("#graphBfsButton"));
            assertNotNull(workspace.lookup("#graphDfsButton"));
            return null;
        });
        Platform.runLater(loadViews);
        loadViews.get(15, TimeUnit.SECONDS);
    }
}
