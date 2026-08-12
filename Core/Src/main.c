/* ============================================================================
 * Bluetooth Lock/Unlock System — with Owner Password + Temporary Token Auth
 * Board   : STM32F407G-DISC1 (STM32F407VG)
 * BT      : HC-05 module on USART2 (PA2 = TX, PA3 = RX), 9600-8-N-1
 * LEDs (on-board Discovery LEDs):
 *      PD14 (LD5, RED)   -> ON when LOCKED
 *      PD12 (LD4, GREEN) -> ON when UNLOCKED
 *      PD15 (LD6, BLUE)  -> toggles every time a UART byte is received
 *      PD13 (LD3, ORANGE)-> blinks 3x on auth failure, solid-blink forever
 *                           on Error_Handler() fatal errors
 * Relay / actuator output : PB0 (drives lock hardware)
 * HC-05 reset control     : PA1 -> wired to HC-05 RESET pin (active LOW pulse)
 *      NOTE: many cheap HC-05 breakout boards do NOT expose the RESET pin on
 *      the header — it's a pad on the underlying EGBT-045MS module. If your
 *      board doesn't expose it, you'll need to solder a wire to that pad, or
 *      instead wire PA1 to a transistor that cuts HC-05's VCC briefly
 *      (power-cycle reset) instead of pulling a RESET line low. Adjust
 *      HC05_Reset() below to match whichever wiring you actually have.
 *
 * ---------------------------------------------------------------------------
 * AUTH / SESSION MODEL (new in this version)
 * ---------------------------------------------------------------------------
 *  - One "owner" password is stored in internal flash (Sector 11) so it
 *    survives power loss / reset. On first boot (blank flash) no password
 *    is configured yet, and the board will ONLY accept SETPASS until one is
 *    set.
 *  - Every command other than SETPASS / AUTH / AUTHTEMP requires an active
 *    session (owner or temporary). Sending LOCK/UNLOCK/STATUS?/CHANGEPASS
 *    without authenticating first returns ERR_NOT_AUTH.
 *  - Wrong owner password on AUTH -> ERR_AUTH_FAIL, session cleared, and the
 *    HC-05 module is hard-reset (per your spec: "wrong password -> hc-05 is
 *    reset"). This drops the current BLE/SPP link, forcing whoever is
 *    connected to reconnect and re-authenticate from scratch.
 *  - GETTOKEN (owner-session only) mints a 6-digit temporary token valid for
 *    30 minutes from the moment it's generated. AUTHTEMP:<token> opens a
 *    temporary session that automatically expires when that 30-minute
 *    window elapses — even if the temp user is mid-session.
 *  - CHANGEPASS:<old>:<new> requires an active OWNER session (not temp) and
 *    the current password to match, then rewrites flash.
 *  - LOGOUT ends whichever session is active.
 *
 * SECURITY NOTE: The temp-token generator below uses a tick-seeded PRNG
 * (not a hardware TRNG — the F407 doesn't have one; only the F42x/F43x line
 * does). This is fine for a low-stakes hobby lock but is guessable in
 * principle. If this ever protects something that matters, swap
 * GenerateToken() for a proper hardware RNG or an externally-supplied token.
 *
 * IDE: STM32CubeIDE 1.19.0 / STM32F4 HAL
 * ==========================================================================*/

#include "stm32f4xx_hal.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

/* ---------------------------- Handles ------------------------------------ */
UART_HandleTypeDef huart2;

/* ---------------------------- Defines ------------------------------------- */
#define CMD_BUF_SIZE      64

#define RED_LED_PORT      GPIOD
#define RED_LED_PIN       GPIO_PIN_14   /* LD5 - LOCK indicator            */
#define GREEN_LED_PORT    GPIOD
#define GREEN_LED_PIN     GPIO_PIN_12   /* LD4 - UNLOCK indicator          */
#define BLUE_LED_PORT     GPIOD
#define BLUE_LED_PIN      GPIO_PIN_15   /* LD6 - UART RX activity          */
#define ORANGE_LED_PORT   GPIOD
#define ORANGE_LED_PIN    GPIO_PIN_13   /* LD3 - error / auth-fail LED     */

#define RELAY_PORT        GPIOB
#define RELAY_PIN         GPIO_PIN_0    /* Relay / lock actuator output    */

#define HC05_RST_PORT     GPIOA
#define HC05_RST_PIN      GPIO_PIN_1    /* HC-05 RESET line (active LOW)   */

/* --- Password / flash storage --- */
#define PASS_FLASH_ADDR   ((uint32_t)0x080E0000)  /* Sector 11, 128KB      */
#define PASS_FLASH_SECTOR FLASH_SECTOR_11
#define PASS_MAX_LEN      16                      /* excl. null terminator */

/* --- Temporary token --- */
#define TOKEN_LEN            6
#define TOKEN_VALID_MS        (30UL * 60UL * 1000UL)  /* 30 minutes         */

/* ---------------------------- Private variables ---------------------------*/
static uint8_t  rxByte;
static uint8_t  cmdBuffer[CMD_BUF_SIZE];
static uint8_t  cmdIndex  = 0;
static volatile uint8_t cmdReady = 0;
static volatile uint32_t lastByteTick = 0;
#define CMD_TIMEOUT_MS   200

typedef enum { STATE_LOCKED = 0, STATE_UNLOCKED } LockState_t;
static LockState_t currentState = STATE_LOCKED;

typedef enum { AUTH_NONE = 0, AUTH_OWNER, AUTH_TEMP } AuthState_t;
static AuthState_t authState = AUTH_NONE;

static char     ownerPassBuf[PASS_MAX_LEN + 1];   /* cached copy of flash  */
static char     currentToken[TOKEN_LEN + 1] = {0};
static uint8_t  tokenActive = 0;
static uint32_t tokenGeneratedTick = 0;
static uint32_t rngState = 0;

/* ---------------------------- Function prototypes -------------------------*/
void SystemClock_Config(void);
static void MX_GPIO_Init(void);
static void MX_USART2_UART_Init(void);
void Error_Handler(void);

static void ProcessCommand(char *cmd);
static void SendResponse(const char *msg);
static void SetLockLED(void);
static void SetUnlockLED(void);
static void BlinkAuthFailLED(void);

static uint8_t IsPasswordConfigured(void);
static void    FlashWritePassword(const char *pass);
static void    FlashReadPassword(char *buf);

static void    HC05_Reset(void);
static void    GenerateToken(char *outToken);
static void    ExpireTokenIfDue(void);

/* ============================================================================
 *                                   MAIN
 * ==========================================================================*/
int main(void)
{
  HAL_Init();
  SystemClock_Config();
  MX_GPIO_Init();
  MX_USART2_UART_Init();

  SetLockLED();

  FlashReadPassword(ownerPassBuf);
  rngState = HAL_GetTick() ^ 0xA5A5A5A5u;

  if (IsPasswordConfigured())
  {
    SendResponse("SYSTEM_READY\r\n");
  }
  else
  {
    SendResponse("SYSTEM_READY_NO_PASS_SET\r\n");
  }

  HAL_UART_Receive_IT(&huart2, &rxByte, 1);

  while (1)
  {
    if (!cmdReady && cmdIndex > 0 && (HAL_GetTick() - lastByteTick) > CMD_TIMEOUT_MS)
    {
      cmdReady = 1;
    }

    if (cmdReady)
    {
      cmdBuffer[cmdIndex] = '\0';
      ProcessCommand((char *)cmdBuffer);

      cmdIndex = 0;
      cmdReady = 0;
      memset(cmdBuffer, 0, CMD_BUF_SIZE);
    }

    /* Kill a temp session / token the instant the 30-minute window closes,
       even with no traffic on the line. */
    ExpireTokenIfDue();
  }
}

/* ============================================================================
 *  UART Rx Complete Callback
 * ==========================================================================*/
void HAL_UART_RxCpltCallback(UART_HandleTypeDef *huart)
{
  if (huart->Instance == USART2)
  {
    HAL_GPIO_TogglePin(BLUE_LED_PORT, BLUE_LED_PIN);
    lastByteTick = HAL_GetTick();

    if (rxByte == '\n' || rxByte == '\r')
    {
      if (cmdIndex > 0)
      {
        cmdReady = 1;
      }
    }
    else if (cmdIndex < (CMD_BUF_SIZE - 1))
    {
      cmdBuffer[cmdIndex++] = rxByte;
    }

    HAL_UART_Receive_IT(&huart2, &rxByte, 1);
  }
}

/* ============================================================================
 *  Command parser helpers
 * ==========================================================================*/
static void TrimTrailing(char *s)
{
  int len = strlen(s);
  while (len > 0 && (s[len-1] == ' ' || s[len-1] == '\t' ||
                      s[len-1] == '\r' || s[len-1] == '\n'))
  {
    s[--len] = '\0';
  }
}

/* Splits "CMD:arg1:arg2" into up to 3 tokens on ':'. Command keyword itself
   is uppercased for matching; the password/token arguments are left exactly
   as typed since passwords are case-sensitive. */
static int SplitCmd(char *cmd, char *tokens[3])
{
  int n = 0;
  char *p = cmd;
  tokens[0] = tokens[1] = tokens[2] = NULL;

  tokens[n++] = p;
  while (*p && n < 3)
  {
    if (*p == ':')
    {
      *p = '\0';
      tokens[n++] = p + 1;
    }
    p++;
  }

  /* Uppercase only the first token (the command keyword) */
  for (char *c = tokens[0]; *c; c++)
  {
    if (*c >= 'a' && *c <= 'z') *c -= 32;
  }
  return n;
}

/* ============================================================================
 *  Command parser
 * ==========================================================================*/
static void ProcessCommand(char *cmd)
{
  TrimTrailing(cmd);

  char *tok[3];
  int nTok = SplitCmd(cmd, tok);
  const char *verb = tok[0];

  /* ---- SETPASS:<newpass> — only allowed before any password exists ---- */
  if (strcmp(verb, "SETPASS") == 0)
  {
    if (IsPasswordConfigured())
    {
      SendResponse("ERR_PASS_ALREADY_SET\r\n");
      return;
    }
    if (nTok < 2 || tok[1] == NULL || strlen(tok[1]) == 0 ||
        strlen(tok[1]) > PASS_MAX_LEN)
    {
      SendResponse("ERR_BAD_PASS\r\n");
      return;
    }
    FlashWritePassword(tok[1]);
    FlashReadPassword(ownerPassBuf);
    SendResponse("ACK_PASS_SET\r\n");
    return;
  }

  /* ---- AUTH:<password> — owner login ---- */
  if (strcmp(verb, "AUTH") == 0)
  {
    if (!IsPasswordConfigured())
    {
      SendResponse("ERR_NO_PASS_CONFIGURED\r\n");
      return;
    }
    if (nTok >= 2 && tok[1] != NULL && strcmp(tok[1], ownerPassBuf) == 0)
    {
      authState = AUTH_OWNER;
      SendResponse("ACK_AUTH_OK\r\n");
    }
    else
    {
      authState = AUTH_NONE;
      SendResponse("ERR_AUTH_FAIL\r\n");
      BlinkAuthFailLED();
      HC05_Reset();   /* per spec: wrong password -> HC-05 resets           */
    }
    return;
  }

  /* ---- GETTOKEN — owner-session only, mints a 30-min temp token ---- */
  if (strcmp(verb, "GETTOKEN") == 0)
  {
    if (authState != AUTH_OWNER)
    {
      SendResponse("ERR_NOT_AUTH\r\n");
      return;
    }
    GenerateToken(currentToken);
    tokenActive = 1;
    tokenGeneratedTick = HAL_GetTick();

    char msg[32];
    snprintf(msg, sizeof(msg), "TOKEN:%s\r\n", currentToken);
    SendResponse(msg);
    return;
  }

  /* ---- AUTHTEMP:<token> — temporary-guest login ---- */
  if (strcmp(verb, "AUTHTEMP") == 0)
  {
    ExpireTokenIfDue();
    if (tokenActive && nTok >= 2 && tok[1] != NULL &&
        strcmp(tok[1], currentToken) == 0)
    {
      authState = AUTH_TEMP;
      SendResponse("ACK_AUTH_TEMP_OK\r\n");
    }
    else
    {
      SendResponse("ERR_AUTH_FAIL\r\n");
      BlinkAuthFailLED();
    }
    return;
  }

  /* ---- CHANGEPASS:<old>:<new> — owner-session only ---- */
  if (strcmp(verb, "CHANGEPASS") == 0)
  {
    if (authState != AUTH_OWNER)
    {
      SendResponse("ERR_NOT_AUTH\r\n");
      return;
    }
    if (nTok < 3 || tok[1] == NULL || tok[2] == NULL ||
        strlen(tok[2]) == 0 || strlen(tok[2]) > PASS_MAX_LEN)
    {
      SendResponse("ERR_BAD_PASS\r\n");
      return;
    }
    if (strcmp(tok[1], ownerPassBuf) != 0)
    {
      SendResponse("ERR_OLD_PASS_WRONG\r\n");
      BlinkAuthFailLED();
      return;
    }
    FlashWritePassword(tok[2]);
    FlashReadPassword(ownerPassBuf);
    SendResponse("ACK_PASS_CHANGED\r\n");
    return;
  }

  /* ---- LOGOUT ---- */
  if (strcmp(verb, "LOGOUT") == 0)
  {
    authState = AUTH_NONE;
    SendResponse("ACK_LOGOUT\r\n");
    return;
  }

  /* ---- Everything below here needs an active session ---- */
  if (authState == AUTH_NONE)
  {
    SendResponse("ERR_NOT_AUTH\r\n");
    return;
  }

  if (strcmp(verb, "LOCK") == 0)
  {
    HAL_GPIO_WritePin(RELAY_PORT, RELAY_PIN, GPIO_PIN_RESET);
    currentState = STATE_LOCKED;
    SetLockLED();
    SendResponse("ACK_LOCK\r\n");
  }
  else if (strcmp(verb, "UNLOCK") == 0)
  {
    HAL_GPIO_WritePin(RELAY_PORT, RELAY_PIN, GPIO_PIN_SET);
    currentState = STATE_UNLOCKED;
    SetUnlockLED();
    SendResponse("ACK_UNLOCK\r\n");
  }
  else if (strcmp(verb, "STATUS?") == 0)
  {
    SendResponse(currentState == STATE_LOCKED ? "STATE_LOCKED\r\n"
                                               : "STATE_UNLOCKED\r\n");
  }
  else
  {
    SendResponse("ERR_CMD\r\n");
  }
}

/* ============================================================================
 *  Helpers
 * ==========================================================================*/
static void SendResponse(const char *msg)
{
  HAL_UART_Transmit(&huart2, (uint8_t *)msg, strlen(msg), HAL_MAX_DELAY);
}

static void SetLockLED(void)
{
  HAL_GPIO_WritePin(RED_LED_PORT,   RED_LED_PIN,   GPIO_PIN_SET);
  HAL_GPIO_WritePin(GREEN_LED_PORT, GREEN_LED_PIN, GPIO_PIN_RESET);
}

static void SetUnlockLED(void)
{
  HAL_GPIO_WritePin(RED_LED_PORT,   RED_LED_PIN,   GPIO_PIN_RESET);
  HAL_GPIO_WritePin(GREEN_LED_PORT, GREEN_LED_PIN, GPIO_PIN_SET);
}

/* Non-fatal visual feedback for a bad password/token: 3 quick orange
   blinks. Uses HAL_Delay, so USART traffic is briefly unserviced (~600 ms)
   during the blink — acceptable for a low-frequency auth-fail event. */
static void BlinkAuthFailLED(void)
{
  for (int i = 0; i < 3; i++)
  {
    HAL_GPIO_WritePin(ORANGE_LED_PORT, ORANGE_LED_PIN, GPIO_PIN_SET);
    HAL_Delay(100);
    HAL_GPIO_WritePin(ORANGE_LED_PORT, ORANGE_LED_PIN, GPIO_PIN_RESET);
    HAL_Delay(100);
  }
}

/* If the temp-token window has closed, kill both the token and any temp
   session that's currently using it. Called every main-loop iteration. */
static void ExpireTokenIfDue(void)
{
  if (tokenActive && (HAL_GetTick() - tokenGeneratedTick) > TOKEN_VALID_MS)
  {
    tokenActive = 0;
    memset(currentToken, 0, sizeof(currentToken));
    if (authState == AUTH_TEMP)
    {
      authState = AUTH_NONE;
    }
  }
}

/* Simple tick-seeded LCG. NOT cryptographically secure — see the file
   header note. Good enough to keep a casual guest from typing a lucky
   6-digit guess on the first try, not good enough to resist a determined
   attacker. */
static uint32_t NextRand(void)
{
  rngState = rngState * 1103515245u + 12345u;
  return (rngState >> 16) & 0x7FFFu;
}

static void GenerateToken(char *outToken)
{
  rngState ^= HAL_GetTick();
  uint32_t val = NextRand() % 1000000u;   /* 6 digits, 000000-999999 */
  snprintf(outToken, TOKEN_LEN + 1, "%06lu", (unsigned long)val);
}

/* Pulses the HC-05 RESET line low, which drops the current SPP/BLE link
   and reboots the module. Adjust the pulse width / polarity to match your
   exact HC-05 breakout if it differs. */
static void HC05_Reset(void)
{
  HAL_GPIO_WritePin(HC05_RST_PORT, HC05_RST_PIN, GPIO_PIN_RESET);
  HAL_Delay(200);
  HAL_GPIO_WritePin(HC05_RST_PORT, HC05_RST_PIN, GPIO_PIN_SET);
  HAL_Delay(500); /* give the module time to reboot before next command */
}

/* ============================================================================
 *  Password flash storage (Sector 11, 0x080E0000, 128KB)
 *  Stored as PASS_MAX_LEN raw bytes, zero-padded. Erased flash reads 0xFF,
 *  so a first byte of 0xFF (or 0x00) means "no password configured yet".
 * ==========================================================================*/
static uint8_t IsPasswordConfigured(void)
{
  uint8_t firstByte = *(uint8_t *)PASS_FLASH_ADDR;
  return (firstByte != 0xFF && firstByte != 0x00);
}

static void FlashReadPassword(char *buf)
{
  memcpy(buf, (void *)PASS_FLASH_ADDR, PASS_MAX_LEN);
  buf[PASS_MAX_LEN] = '\0';
  /* Trim at the first 0xFF/NUL so strcmp() works cleanly against it */
  for (int i = 0; i < PASS_MAX_LEN; i++)
  {
    if ((uint8_t)buf[i] == 0xFF || buf[i] == '\0')
    {
      buf[i] = '\0';
      break;
    }
  }
}

static void FlashWritePassword(const char *pass)
{
  HAL_FLASH_Unlock();
  __HAL_FLASH_CLEAR_FLAG(FLASH_FLAG_EOP  | FLASH_FLAG_OPERR | FLASH_FLAG_WRPERR |
                          FLASH_FLAG_PGAERR | FLASH_FLAG_PGPERR | FLASH_FLAG_PGSERR);

  FLASH_EraseInitTypeDef eraseInit = {0};
  uint32_t sectorError = 0;
  eraseInit.TypeErase    = FLASH_TYPEERASE_SECTORS;
  eraseInit.VoltageRange = FLASH_VOLTAGE_RANGE_3;
  eraseInit.Sector       = PASS_FLASH_SECTOR;
  eraseInit.NbSectors    = 1;

  if (HAL_FLASHEx_Erase(&eraseInit, &sectorError) != HAL_OK)
  {
    HAL_FLASH_Lock();
    Error_Handler();
  }

  uint32_t addr = PASS_FLASH_ADDR;
  int len = strlen(pass);
  for (int i = 0; i < PASS_MAX_LEN; i++)
  {
    uint8_t b = (i < len) ? (uint8_t)pass[i] : 0x00;
    if (HAL_FLASH_Program(FLASH_TYPEPROGRAM_BYTE, addr + i, b) != HAL_OK)
    {
      HAL_FLASH_Lock();
      Error_Handler();
    }
  }
  HAL_FLASH_Lock();
}

/* ============================================================================
 *  NOTE: HAL_UART_MspInit is intentionally NOT defined here.
 *  CubeMX auto-generates it in Core/Src/stm32f4xx_hal_msp.c once USART2 is
 *  enabled (Asynchronous mode + NVIC "USART2 global interrupt" checked in
 *  the .ioc). Defining it again here causes a "multiple definition" linker
 *  error. If PA2/PA3 aren't being configured correctly, edit the existing
 *  HAL_UART_MspInit() inside stm32f4xx_hal_msp.c instead of adding a new one.
 * ==========================================================================*/

static void MX_USART2_UART_Init(void)
{
  huart2.Instance          = USART2;
  huart2.Init.BaudRate     = 9600;
  huart2.Init.WordLength   = UART_WORDLENGTH_8B;
  huart2.Init.StopBits     = UART_STOPBITS_1;
  huart2.Init.Parity       = UART_PARITY_NONE;
  huart2.Init.Mode         = UART_MODE_TX_RX;
  huart2.Init.HwFlowCtl    = UART_HWCONTROL_NONE;
  huart2.Init.OverSampling = UART_OVERSAMPLING_16;

  if (HAL_UART_Init(&huart2) != HAL_OK)
  {
    Error_Handler();
  }
}

/* ============================================================================
 *  GPIO Init - LEDs (PD12/13/14/15) + Relay output (PB0) + HC-05 RST (PA1)
 * ==========================================================================*/
static void MX_GPIO_Init(void)
{
  GPIO_InitTypeDef GPIO_InitStruct = {0};

  __HAL_RCC_GPIOD_CLK_ENABLE();
  __HAL_RCC_GPIOB_CLK_ENABLE();
  __HAL_RCC_GPIOA_CLK_ENABLE();

  HAL_GPIO_WritePin(GPIOD, GPIO_PIN_12 | GPIO_PIN_13 | GPIO_PIN_14 | GPIO_PIN_15,
                     GPIO_PIN_RESET);
  HAL_GPIO_WritePin(RELAY_PORT, RELAY_PIN, GPIO_PIN_RESET);
  HAL_GPIO_WritePin(HC05_RST_PORT, HC05_RST_PIN, GPIO_PIN_SET); /* idle HIGH */

  GPIO_InitStruct.Pin   = GPIO_PIN_12 | GPIO_PIN_13 | GPIO_PIN_14 | GPIO_PIN_15;
  GPIO_InitStruct.Mode  = GPIO_MODE_OUTPUT_PP;
  GPIO_InitStruct.Pull  = GPIO_NOPULL;
  GPIO_InitStruct.Speed = GPIO_SPEED_FREQ_LOW;
  HAL_GPIO_Init(GPIOD, &GPIO_InitStruct);

  GPIO_InitStruct.Pin   = RELAY_PIN;
  HAL_GPIO_Init(RELAY_PORT, &GPIO_InitStruct);

  GPIO_InitStruct.Pin   = HC05_RST_PIN;
  HAL_GPIO_Init(HC05_RST_PORT, &GPIO_InitStruct);
}

/* ============================================================================
 *  System Clock Config - 168 MHz from 8 MHz HSE (standard F407-Disc setup)
 * ==========================================================================*/
void SystemClock_Config(void)
{
  RCC_OscInitTypeDef RCC_OscInitStruct = {0};
  RCC_ClkInitTypeDef RCC_ClkInitStruct = {0};

  __HAL_RCC_PWR_CLK_ENABLE();
  __HAL_PWR_VOLTAGESCALING_CONFIG(PWR_REGULATOR_VOLTAGE_SCALE1);

  RCC_OscInitStruct.OscillatorType = RCC_OSCILLATORTYPE_HSE;
  RCC_OscInitStruct.HSEState       = RCC_HSE_ON;
  RCC_OscInitStruct.PLL.PLLState   = RCC_PLL_ON;
  RCC_OscInitStruct.PLL.PLLSource  = RCC_PLLSOURCE_HSE;
  RCC_OscInitStruct.PLL.PLLM       = 8;
  RCC_OscInitStruct.PLL.PLLN       = 336;
  RCC_OscInitStruct.PLL.PLLP       = RCC_PLLP_DIV2;
  RCC_OscInitStruct.PLL.PLLQ       = 7;
  if (HAL_RCC_OscConfig(&RCC_OscInitStruct) != HAL_OK)
  {
    Error_Handler();
  }

  RCC_ClkInitStruct.ClockType = RCC_CLOCKTYPE_HCLK  | RCC_CLOCKTYPE_SYSCLK |
                                 RCC_CLOCKTYPE_PCLK1 | RCC_CLOCKTYPE_PCLK2;
  RCC_ClkInitStruct.SYSCLKSource   = RCC_SYSCLKSOURCE_PLLCLK;
  RCC_ClkInitStruct.AHBCLKDivider  = RCC_SYSCLK_DIV1;
  RCC_ClkInitStruct.APB1CLKDivider = RCC_HCLK_DIV4;
  RCC_ClkInitStruct.APB2CLKDivider = RCC_HCLK_DIV2;

  if (HAL_RCC_ClockConfig(&RCC_ClkInitStruct, FLASH_LATENCY_5) != HAL_OK)
  {
    Error_Handler();
  }
}

/* ============================================================================
 *  Error Handler - blinks the Orange LED forever
 * ==========================================================================*/
void Error_Handler(void)
{
  __disable_irq();
  while (1)
  {
    HAL_GPIO_TogglePin(ORANGE_LED_PORT, ORANGE_LED_PIN);
    HAL_Delay(200);
  }
}
