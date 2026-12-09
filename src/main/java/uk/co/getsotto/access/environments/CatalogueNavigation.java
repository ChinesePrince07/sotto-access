package uk.co.getsotto.access.environments;

import java.nio.charset.StandardCharsets;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.web.util.UriUtils;

public record CatalogueNavigation(Integer page, String search) {
    public CatalogueNavigation {
        search = search.strip();
    }

    public static CatalogueNavigation from(int page, String search) {
        return new CatalogueNavigation(page > 1 ? page : null, search);
    }

    public String path(String template, Object... variables) {
        String path = UriComponentsBuilder.fromPath(template).encode().buildAndExpand(variables).toUriString();
        if (page != null) path += "?page=" + page;
        if (!search.isEmpty()) {
            path += (page == null ? "?" : "&") + "q=" + UriUtils.encode(search, StandardCharsets.UTF_8);
        }
        return path;
    }
}
