package net.englandtechnologies.vaultapi.vault;

import jakarta.servlet.http.HttpServletRequest;
import net.englandtechnologies.vaultapi.vault.VaultDtos.ReplaceSlotsRequest;
import net.englandtechnologies.vaultapi.vault.VaultDtos.SlotsResponse;
import net.englandtechnologies.vaultapi.web.ClientIpResolver;
import org.springframework.http.HttpHeaders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The caller's vault key slots. No file endpoints exist: files stay on the client.
 */
@RestController
@RequestMapping("/v1/vault")
public class VaultController {

    private final VaultService vault;
    private final ClientIpResolver clientIp;

    public VaultController(VaultService vault, ClientIpResolver clientIp) {
        this.vault = vault;
        this.clientIp = clientIp;
    }

    /**
     * Reads the caller's slots. Needs the {@code files.manage} action.
     */
    @GetMapping("/slots")
    public SlotsResponse slots(@RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
                               HttpServletRequest request) {
        return vault.slots(authorization, clientIp.of(request));
    }

    /**
     * Replaces the caller's slots. Needs the {@code files.manage} action and the current password.
     */
    @PutMapping("/slots")
    public SlotsResponse replace(@RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
                                 @RequestBody ReplaceSlotsRequest body, HttpServletRequest request) {
        return vault.replace(authorization, body, clientIp.of(request));
    }
}
