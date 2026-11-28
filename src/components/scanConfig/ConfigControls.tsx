import type { ChangeEvent, ReactNode } from 'react';
import { Box, FormControlLabel, Switch, TextField, Typography } from '@mui/material';
import type { SwitchProps, TextFieldProps } from '@mui/material';

interface ConfigToggleProps {
  checked: boolean;
  onChange: SwitchProps['onChange'];
  label: ReactNode;
  hint?: ReactNode;
  className?: string;
}

export function ConfigToggle({ checked, onChange, label, hint, className }: ConfigToggleProps) {
  return (
    <>
      <FormControlLabel control={<Switch checked={checked} onChange={onChange} />} label={label} />
      {hint && (
        <Typography variant="caption" className={className ?? 'block mt-1'} sx={{ color: 'text.disabled' }}>
          {hint}
        </Typography>
      )}
    </>
  );
}

interface ConfigTextFieldProps {
  label: string;
  value: string;
  onChange: TextFieldProps['onChange'];
  hint: ReactNode;
}

export function ConfigTextField({ label, value, onChange, hint }: ConfigTextFieldProps) {
  return (
    <>
      <TextField
        size="small"
        label={label}
        value={value}
        onChange={onChange}
        slotProps={{ htmlInput: { 'aria-label': label } }}
      />
      <Typography variant="caption" sx={{ color: 'text.disabled' }}>{hint}</Typography>
    </>
  );
}

interface ConfigNumberFieldProps {
  label: string;
  value: number | '';
  min?: number;
  max?: number;
  placeholder?: string;
  onChange: (event: ChangeEvent<HTMLInputElement>) => void;
}

export function ConfigNumberField({ label, value, min, max, placeholder, onChange }: ConfigNumberFieldProps) {
  return (
    <Box>
      <Typography variant="caption" sx={{ color: 'text.secondary' }}>{label}</Typography>
      <input
        type="number"
        min={min}
        max={max}
        className="w-full px-3 py-2 border rounded text-sm"
        aria-label={label}
        placeholder={placeholder}
        value={value}
        onChange={onChange}
      />
    </Box>
  );
}
